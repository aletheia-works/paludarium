//! What Linux 7.4 does, by the rows of the measuring program named in each.

use super::*;
use crate::nproc::{Charge, Counts, Place, User};
use crate::signals::PendingTarget;
use crate::users::Most;
use crate::{SignalInbox, ThreadState, signals};

const USER: User = (1, 1000);
const OWNER: User = (1, 7);
const RT: i32 = 40;

/// A task of `USER`, and an account of it with `limit`.
fn task(owners: Vec<(User, Most)>, limit: u64) -> (Arc<Counts>, Arc<Charge>, Account) {
    let counts = Arc::new(Counts::default());
    let place = Place { user: USER, owners };
    let task = Arc::new(counts.first(place));
    let account = Account::new(Counted::new(&task), &Arc::new(Limit::new(limit)));
    (counts, task, account)
}
fn queued(number: i32, code: i32) -> PendingSignal {
    PendingSignal {
        queued: Some([1; 48]),
        ..PendingSignal::user(number, code)
    }
}

/// `raw_codes`, `kill_standard`, `kill_realtime`, `tgkill_both`: what a user
/// at its limit gets by the signal and its `si_code`.
#[test]
fn a_signal_past_the_limit_goes_by_its_number_and_code() {
    let (counts, task, account) = task(Vec::new(), 1);
    let mut first = queued(RT, -1);
    account.queue(&mut first).unwrap();
    assert_eq!((counts.signals_of(USER), account.queued()), (1, 1));
    for (number, code, held) in [
        (10, 0, Some(true)),
        (10, 1, Some(true)),
        (10, 128, Some(true)),
        (10, -1, Some(false)),
        (10, -6, Some(false)),
        (RT, 0, Some(false)),
        (RT, 1, None),
        (RT, 128, None),
        (RT, -1, None),
        (RT, -6, None),
    ] {
        let mut signal = queued(number, code);
        let result = account.queue(&mut signal);
        let what = format!("{number} {code}");
        let Some(held) = held else {
            assert_eq!(result, Err(Errno::EAGAIN), "{what}");
            continue;
        };
        assert_eq!(result, Ok(()), "{what}");
        assert_eq!(matches!(signal.share, Share::Held(..)), held, "{what}");
        let (info, code) = if held { ([1; 48], code) } else { ([0; 48], 0) };
        assert_eq!((signal.queued, signal.code), (Some(info), code), "{what}");
        assert_eq!(counts.signals_of(USER), 1 + u64::from(held), "{what}");
    }
    assert_eq!(count_timer(&task, 1).err(), Some(Errno::EAGAIN));
    // SIGKILL counts for nobody.
    let mut kill = PendingSignal::user(9, 0);
    account.queue(&mut kill).unwrap();
    assert_eq!(counts.signals_of(USER), 1);
    drop(first);
    assert_eq!(counts.signals_of(USER), 0);
    assert!(count_timer(&task, 1).is_ok());
}

/// `ns_inside`, `ns_outside_sees`: a user namespace's signals count for its
/// owner, up to the owner's limit as it was made.
#[test]
fn a_namespaces_signals_count_for_its_owner() {
    let most = Most {
        signals: 2,
        ..Most::UNLIMITED
    };
    let (counts, task, _) = task(vec![(OWNER, most)], 50);
    let held: Vec<_> = (0..9).map_while(|_| count_timer(&task, 50).ok()).collect();
    assert_eq!(held.len(), 2);
    let of = |counts: &Counts| (counts.signals_of(USER), counts.signals_of(OWNER));
    assert_eq!(of(&counts), (2, 2));
    drop(held);
    assert_eq!(of(&counts), (0, 0));
}

/// `two_kills`, `kill_realtime`, `bare_first`, `bare_second`: a signal with
/// only its number is one with any other of that number.
#[test]
fn a_signal_without_its_siginfo_is_one_with_the_others() {
    let bare = PendingSignal {
        share: Share::Bare,
        ..PendingSignal::user(RT, 0)
    };
    let mut pending = vec![bare.clone()];
    assert!(joins(&mut pending, &bare));
    let thread = PendingSignal {
        target: PendingTarget::Thread,
        ..bare.clone()
    };
    assert!(!joins(&mut pending, &thread));
    // One that has its siginfo takes its place.
    assert!(!joins(&mut pending, &queued(RT, -1)));
    assert!(pending.is_empty());
    pending.push(queued(RT, -1));
    assert!(joins(&mut pending, &bare));
    assert!(!joins(&mut pending, &queued(RT, -1)));
    assert!(!joins(&mut pending, &queued(10, 0)));
    pending.push(queued(10, 0));
    assert!(joins(&mut pending, &queued(10, 0)));
}

/// `timer_after_bare`: a timer's signal takes the place of one that has only
/// its number, a standard one's too, and of no other.
#[test]
fn a_timers_signal_replaces_one_without_its_siginfo() {
    let bare = |number| PendingSignal {
        share: Share::Bare,
        ..PendingSignal::user(number, 0)
    };
    let timer = |number| PendingSignal {
        timer: Some(crate::signals::TimerSignal {
            id: 0,
            made: 0,
            overrun: 0,
            value: 0,
            seq: 0,
            periodic: false,
        }),
        ..PendingSignal::user(number, crate::signals::SI_TIMER)
    };
    let mut pending = vec![bare(RT), queued(RT, -1), bare(12), bare(10), queued(10, 0)];
    replace_bare(&mut pending, 5);
    assert_eq!(pending.len(), 5);
    pending.extend([timer(RT), timer(10)]);
    replace_bare(&mut pending, 5);
    let left: Vec<_> = pending.iter().map(|s| (s.number, s.code)).collect();
    assert_eq!(left, [(RT, -1), (12, 0), (10, 0), (RT, -2), (10, -2)]);
}

/// `directed_timers`: a timer's signal for the thread alone waits beside any
/// other of its number, but for one with its number alone and for its own.
#[test]
fn a_timers_signal_for_a_thread_is_one_with_its_own_only() {
    let timer = |id, overrun, seq| PendingSignal {
        timer: Some(crate::signals::TimerSignal {
            id,
            made: 0,
            overrun,
            value: 0,
            seq,
            periodic: true,
        }),
        ..PendingSignal::thread(10, crate::signals::SI_TIMER)
    };
    let bare = PendingSignal {
        share: Share::Bare,
        ..PendingSignal::thread(10, 0)
    };
    let inbox = SignalInbox::default();
    let mut state = ThreadState {
        signal_mask: !0,
        ..ThreadState::default()
    };
    let left = |state: &ThreadState| -> Vec<_> {
        let of = |s: &PendingSignal| (s.code, s.timer.map(|t| (t.id, t.overrun)));
        state.pending.iter().map(of).collect()
    };
    signals::queue(&mut state, bare);
    inbox.send_timer(timer(1, 0, 0), true);
    inbox.drain(&mut state);
    assert_eq!(left(&state), [(-2, Some((1, 0)))]);
    inbox.send_timer(timer(2, 0, 0), true);
    inbox.send_timer(timer(1, 3, 0), true);
    inbox.drain(&mut state);
    assert_eq!(left(&state), [(-2, Some((1, 4))), (-2, Some((2, 0)))]);
    // Set again, it counts from there.
    inbox.send_timer(timer(1, 1, 1), true);
    inbox.drain(&mut state);
    assert_eq!(left(&state), [(-2, Some((1, 1))), (-2, Some((2, 0)))]);
    // A signal with its siginfo stays.
    state.pending = vec![PendingSignal::thread(10, -6)].into();
    inbox.send_timer(timer(1, 0, 1), true);
    inbox.drain(&mut state);
    assert_eq!(left(&state), [(-6, None), (-2, Some((1, 0)))]);
}

/// `timer_id_again`: the signal of a deleted timer is not that of another
/// that has its ID since, which queues its own.
#[test]
fn a_timers_signal_is_not_one_with_that_of_an_earlier_timer_of_its_id() {
    let timer = |made, number| PendingSignal {
        timer: Some(crate::signals::TimerSignal {
            id: 7,
            made,
            overrun: 0,
            value: made,
            seq: 1,
            periodic: false,
        }),
        ..PendingSignal::thread(number, crate::signals::SI_TIMER)
    };
    let inbox = SignalInbox::default();
    let mut state = ThreadState {
        signal_mask: !0,
        ..ThreadState::default()
    };
    // Taken in, and still in the inbox.
    for drains in [true, false] {
        state.pending.clear();
        inbox.send_timer(timer(1, 10), true);
        if drains {
            inbox.drain(&mut state);
        }
        inbox.send_timer(timer(2, 12), true);
        inbox.drain(&mut state);
        let of = |s: &PendingSignal| (s.number, s.timer.map(|t| t.value));
        let left: Vec<_> = state.pending.iter().map(of).collect();
        assert_eq!(left, [(10, Some(1)), (12, Some(2))], "{drains}");
    }
}

/// The SIGPIPE of a write joins one another thread sent during the call,
/// which still waits in the inbox.
#[test]
fn a_broken_pipe_adds_no_signal_to_one_that_waits_in_the_inbox() {
    let inbox = SignalInbox::default();
    let mut state = ThreadState {
        signal_mask: !0,
        ..ThreadState::default()
    };
    inbox
        .send_pending(PendingSignal::thread(13, signals::SI_TKILL))
        .unwrap();
    inbox.send_own(&mut state, PendingSignal::thread(13, 0));
    inbox.drain(&mut state);
    let left: Vec<_> = state.pending.iter().map(|s| s.code).collect();
    assert_eq!(left, [signals::SI_TKILL]);
    // With none, it is sent; and one for the process is another.
    state.pending.clear();
    inbox.send_pending(PendingSignal::user(13, 0)).unwrap();
    inbox.send_own(&mut state, PendingSignal::thread(13, 0));
    assert_eq!(state.pending.len(), 1);
}

/// Runs `one` and `other` at the same moment.
fn together(one: impl FnOnce() + Send, other: impl FnOnce() + Send) {
    let ready = std::sync::atomic::AtomicUsize::new(0);
    let start = || {
        ready.fetch_add(1, Ordering::SeqCst);
        while ready.load(Ordering::SeqCst) < 2 {
            std::hint::spin_loop();
        }
    };
    std::thread::scope(|scope| {
        scope.spawn(|| {
            start();
            other();
        });
        start();
        one();
    });
}

/// The SIGPIPE of a write and one another thread sends at the same moment
/// are one, whichever comes first.
#[test]
fn a_broken_pipe_and_a_sent_sigpipe_at_once_count_as_one() {
    let (_, task, account) = task(Vec::new(), 9);
    let inbox = SignalInbox::default();
    inbox.count_in(account);
    let mut state = ThreadState {
        signal_mask: !0,
        counted: Counted::new(&task),
        seat: crate::targets::Seat::Thread(Arc::clone(inbox.tif())),
        ..ThreadState::default()
    };
    for round in 0..3_000 {
        inbox.drain(&mut state);
        state.pending.clear();
        signals::refresh_own(&state);
        assert_eq!(task.signals(), 0);
        together(
            || inbox.send_own(&mut state, PendingSignal::thread(13, 0)),
            || {
                let sent = PendingSignal::thread(13, signals::SI_TKILL);
                inbox.send_pending(sent).unwrap();
            },
        );
        assert_eq!(task.signals(), 1, "round {round}");
    }
}

/// A signal sent while its thread has one of the number is one with that,
/// though the thread takes it before it looks for more.
#[test]
fn a_signal_sent_beside_one_taken_in_never_comes() {
    let (counts, task, account) = task(Vec::new(), 1);
    let inbox = SignalInbox::default();
    inbox.count_in(account);
    let mut state = ThreadState {
        signal_mask: !0,
        counted: Counted::new(&task),
        seat: crate::targets::Seat::Thread(Arc::clone(inbox.tif())),
        ..ThreadState::default()
    };
    let send = |number, code| inbox.send_pending(PendingSignal::thread(number, code));
    send(10, -6).unwrap();
    inbox.drain(&mut state);
    send(10, -6).unwrap();
    signals::take_pending(&mut state, 0);
    send(RT, -6).unwrap();
    inbox.drain(&mut state);
    let left: Vec<_> = state.pending.iter().map(|s| s.number).collect();
    assert_eq!((left, counts.signals_of(USER)), (vec![RT], 1));
    // Taken, the next one comes.
    send(10, -6).unwrap();
    inbox.drain(&mut state);
    assert_eq!(state.pending.len(), 2);
}

/// `at_limit`, `two_kills`: an inbox counts what it queues, its thread keeps
/// the count while the signal is pending, and taking it gives it back.
#[test]
fn an_inbox_counts_what_it_queues_until_it_is_taken() {
    let (counts, task, account) = task(Vec::new(), 2);
    let inbox = SignalInbox::default();
    inbox.count_in(account);
    let mut state = ThreadState {
        signal_mask: !0,
        counted: Counted::new(&task),
        ..ThreadState::default()
    };
    let send = |number, code| inbox.send_pending(PendingSignal::thread(number, code));
    // Counted before the thread first tells what it has, and once.
    send(10, -6).unwrap();
    assert_eq!(counts.signals_of(USER), 1);
    send(10, -6).unwrap();
    assert_eq!(counts.signals_of(USER), 1);
    send(RT, -6).unwrap();
    assert_eq!(send(RT, -6), Err(Errno::EAGAIN));
    assert_eq!(counts.signals_of(USER), 2);
    inbox.drain(&mut state);
    assert_eq!((state.pending.len(), counts.signals_of(USER)), (2, 2));
    // One more of a number the thread has already is not queued.
    send(10, -6).unwrap();
    inbox.drain(&mut state);
    assert_eq!((state.pending.len(), counts.signals_of(USER)), (2, 2));
    // One the thread raises itself counts past the limit.
    signals::queue(&mut state, PendingSignal::user(13, 0));
    assert_eq!(counts.signals_of(USER), 3);
    let taken = signals::take_pending(&mut state, 0);
    assert_eq!((taken.number, counts.signals_of(USER)), (10, 2));
    drop(state);
    assert_eq!(counts.signals_of(USER), 0);
}

/// Sending a real-time signal looks for one with its number alone only once
/// its process was sent such a one, which it then takes the place of.
#[test]
fn a_real_time_signal_looks_for_a_bare_one_once_there_was_one() {
    let (_counts, _task, account) = task(Vec::new(), 1);
    let inbox = SignalInbox::default();
    inbox.count_in(account.clone());
    let beside = |signal: &PendingSignal| match signal.share {
        Share::Held(_, beside) => beside,
        _ => panic!("not counted"),
    };
    let mut state = ThreadState {
        signal_mask: !0,
        ..ThreadState::default()
    };
    let send = |number, code| inbox.send_pending(PendingSignal::thread(number, code));
    send(RT, -1).unwrap();
    // At the limit, `kill`'s has its number alone.
    send(RT + 1, 0).unwrap();
    inbox.drain(&mut state);
    assert_eq!(beside(&state.pending[0]), Beside::No);
    account.limit.soft.store(9, Ordering::Relaxed);
    send(RT + 1, -1).unwrap();
    inbox.drain(&mut state);
    assert_eq!(state.pending.len(), 2);
    assert_eq!(beside(&state.pending[1]), Beside::Maybe);
}
