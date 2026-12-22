//! What Linux 7.4 does, by the rows of the measuring program named in each.

use super::*;

const FIRST: u32 = 1;
const ALICE: User = (FIRST, 1000);
const ROOT: User = (FIRST, 0);
const NONE: u64 = u64::MAX;

fn at(user: User) -> Place {
    Place {
        user,
        owners: Vec::new(),
    }
}
fn most(tasks: u64) -> Most {
    Most {
        tasks,
        ..Most::UNLIMITED
    }
}
/// `count` tasks of `user`, whatever its limit, and the counts they are in.
fn crowd(user: User, count: usize) -> (Arc<Counts>, Vec<Charge>) {
    let counts = Arc::new(Counts::default());
    let tasks = (0..count).map(|_| counts.first(at(user))).collect();
    (counts, tasks)
}
/// The tasks `maker` can make in `place` before it is refused, at most 9.
fn grow(maker: &Charge, place: &Place, limit: u64) -> Vec<Charge> {
    (0..9)
        .map_while(|_| maker.make(place.clone(), Some(limit)).ok())
        .collect()
}

/// `at_limit`, `lowered`: the maker counts, and 0 allows no more than 1.
#[test]
fn a_user_has_as_many_tasks_as_its_limit() {
    for (limit, made) in [(0, 0), (1, 0), (2, 1), (3, 2), (NONE, 9)] {
        let (counts, tasks) = crowd(ALICE, 1);
        let more = grow(&tasks[0], &at(ALICE), limit);
        assert_eq!(more.len(), made, "limit {limit}");
        assert_eq!(counts.of(ALICE), made as u64 + 1, "limit {limit}");
        drop((more, tasks));
        assert!(counts.is_empty(), "limit {limit}");
    }
}

/// `root`, `cap_resource`, `cap_admin`: an exempt maker still counts.
#[test]
fn an_exempt_maker_goes_past_the_limit_and_counts() {
    let (counts, tasks) = crowd(ALICE, 1);
    let more: Vec<_> = (0..3)
        .map(|_| tasks[0].make(at(ALICE), None).unwrap())
        .collect();
    assert_eq!(counts.of(ALICE), 4);
    assert_eq!(tasks[0].make(at(ALICE), Some(4)).err(), Some(Errno::EAGAIN));
    drop((more, tasks));
    assert!(counts.is_empty());
}

/// `ns_raised_outside`, `ns_own_count`: a namespace's tasks count for its
/// owner, up to the owner's limit as it was made; a refusal charges neither.
#[test]
fn a_namespace_counts_for_its_owner() {
    let (counts, tasks) = crowd(ALICE, 3);
    let inside = Place {
        user: (2, 1000),
        owners: vec![(ALICE, most(4))],
    };
    tasks[0].enter(inside.clone());
    assert_eq!((counts.of(ALICE), counts.of((2, 1000))), (3, 1));
    let more = grow(&tasks[0], &inside, 50);
    assert_eq!(more.len(), 1);
    assert_eq!((counts.of(ALICE), counts.of((2, 1000))), (4, 2));
    // Outside, they are Alice's as well.
    assert!(tasks[1].make(at(ALICE), Some(4)).is_err());
    assert!(tasks[1].make(at(ALICE), Some(5)).is_ok());
    drop((more, tasks));
    assert!(counts.is_empty());
}

/// `ns_lowered`: inside, the limit counts the namespace's own tasks only.
#[test]
fn a_limit_inside_a_namespace_counts_its_own_tasks() {
    let (_counts, tasks) = crowd(ALICE, 4);
    let inside = Place {
        user: (2, 1000),
        owners: vec![(ALICE, most(50))],
    };
    tasks[0].enter(inside.clone());
    assert_eq!(grow(&tasks[0], &inside, 3).len(), 2);
}

/// A root task that takes Alice's user, who has `others`, with a limit of 3.
fn becomes_alice(others: usize) -> (Arc<Counts>, Vec<Charge>, Charge) {
    let (counts, tasks) = crowd(ALICE, others);
    let task = counts.first(at(ROOT));
    task.change_user(at(ALICE), 3, false);
    assert_eq!((counts.of(ROOT), counts.of(ALICE)), (0, others as u64 + 1));
    (counts, tasks, task)
}

/// `exec_three`, `exec_four`: the change counts the user's other tasks.
#[test]
fn exec_after_a_change_to_a_user_past_its_limit() {
    for (others, exec) in [(1, Ok(())), (3, Ok(())), (4, Err(Errno::EAGAIN))] {
        let (_counts, _tasks, task) = becomes_alice(others);
        assert_eq!(task.exec(|| 3), exec, "{others} others");
        // `exec_over`: a refusal leaves the mark.
        assert_eq!(task.exec(|| 3), exec, "{others} others, again");
    }
}

/// `exec_edge`: this task counts at the exec itself.
#[test]
fn exec_goes_through_once_the_user_is_at_its_limit() {
    let (_counts, mut tasks, task) = becomes_alice(5);
    tasks.truncate(3);
    assert_eq!(task.exec(|| 3), Err(Errno::EAGAIN));
    tasks.truncate(2);
    assert_eq!(task.exec(|| 3), Ok(()));
}

/// `exec_raised_lowered`, `exec_enoent`: a raised limit lets an exec
/// through, which is what takes the mark away.
#[test]
fn exec_takes_the_mark_away_and_a_raised_limit_does_not() {
    let (_counts, _tasks, task) = becomes_alice(5);
    assert_eq!(task.exec(|| 3), Err(Errno::EAGAIN));
    assert_eq!(task.exec(|| 50), Ok(()));
    assert_eq!(task.exec(|| 3), Ok(()));
}

/// `exec_unmarked`, `exec_effective`: only a change of the user marks.
#[test]
fn exec_of_a_task_that_kept_its_user_never_fails() {
    let (_counts, tasks) = crowd(ALICE, 5);
    assert_eq!(tasks[0].exec(|| 2), Ok(()));
    tasks[0].change_user(at(ALICE), 2, false);
    assert_eq!(tasks[0].exec(|| 2), Ok(()));
}

/// `exec_same_raised`: a change to the same user leaves the mark.
#[test]
fn a_change_to_the_same_user_keeps_the_mark() {
    let (_counts, _tasks, task) = becomes_alice(5);
    task.change_user(at(ALICE), 50, false);
    assert_eq!(task.exec(|| 3), Err(Errno::EAGAIN));
}

/// `exec_to_root`: root is not marked, and a mark goes with the change.
#[test]
fn a_change_to_root_takes_the_mark_away() {
    let (_counts, _tasks, task) = becomes_alice(5);
    task.change_user(at(ROOT), 0, true);
    assert_eq!(task.exec(|| 0), Ok(()));
}

/// `exec_fork_first`, `exec_child`: a clone that goes through hands the mark
/// to the new task; one refused leaves it.
#[test]
fn a_clone_hands_the_mark_to_the_new_task() {
    let (counts, tasks, task) = becomes_alice(5);
    assert!(task.make(at(ALICE), Some(3)).is_err());
    assert_eq!(task.exec(|| 3), Err(Errno::EAGAIN));
    let child = task.make(at(ALICE), None).unwrap();
    assert_eq!(task.exec(|| 3), Ok(()));
    assert_eq!(child.exec(|| 3), Err(Errno::EAGAIN));
    drop((child, task, tasks));
    assert!(counts.is_empty());
}

/// Clones, changes of user and ends on several threads lose no count.
#[test]
fn the_counts_end_at_nothing_whatever_runs_at_once() {
    let (counts, tasks) = crowd(ALICE, 4);
    std::thread::scope(|scope| {
        for task in &tasks {
            scope.spawn(|| {
                for turn in 0..500 {
                    let made = task.make(at(ALICE), Some(6));
                    task.change_user(at(if turn % 2 == 0 { ROOT } else { ALICE }), 2, false);
                    let _ = task.exec(|| 2);
                    drop(made);
                }
            });
        }
    });
    assert_eq!((counts.of(ALICE), counts.of(ROOT)), (4, 0));
    drop(tasks);
    assert!(counts.is_empty());
}
