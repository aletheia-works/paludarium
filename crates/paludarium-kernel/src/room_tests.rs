//! Calls whose memory a guest sizes, on a host that has none for it: each
//! gives `ENOMEM`, and does what it is asked where there is room.
#![allow(clippy::unwrap_used)]
use crate::nosymfollow_tests::Env;
use crate::room::MOST;
use paludarium_types::GuestAddr;

const MMAP: u64 = 9;
const SEMGET: u64 = 64;
const SEMOP: u64 = 65;
const SEMCTL: u64 = 66;
const MSGGET: u64 = 68;
const MSGSND: u64 = 69;
const MSGRCV: u64 = 70;
const BPF: u64 = 321;
const GETALL: u64 = 13;
const SETALL: u64 = 17;
const SEM_UNDO: u16 = 0x1000;
const NOWAIT: u64 = 0o4000;
const MSG_COPY: u64 = 0o40000;
const ENOMEM: i64 = -12;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
/// Where the tests map memory of their own, and what no test maps.
const AT: u64 = 0x5000_0000;
const NOWHERE: u64 = 0x10;

fn env() -> Env {
    let e = Env::new();
    e.m.map_shared(
        Some(GuestAddr(AT)),
        0x20000,
        paludarium_mmu::Prot::READ_WRITE,
        paludarium_mmu::MappingKind::Anonymous,
    )
    .unwrap();
    e
}

/// The call on a host with 1000 bytes at once, then on one with enough.
fn both(e: &mut Env, n: u64, a: [u64; 5]) -> (i64, i64) {
    MOST.set(1000);
    let none = e.call(n, a);
    MOST.set(usize::MAX);
    (none, e.call(n, a))
}

fn sysctl(e: &mut Env, path: &str, text: &str) {
    let fd = e.on(2, path, [1, 0]);
    assert!(fd >= 0, "{path}: {fd}");
    let at = e.put(0, text);
    assert_eq!(
        e.call(1, [fd as u64, at, text.len() as u64, 0, 0]),
        text.len() as i64
    );
}

/// A `union bpf_attr` of 32-bit words at their places.
fn bpf(e: &mut Env, command: u64, words: &[(u64, u32)]) -> [u64; 5] {
    let at = AT + 0x1f000;
    e.m.write(GuestAddr(at), &[0; 128]).unwrap();
    for &(place, word) in words {
        e.m.write(GuestAddr(at + place), &word.to_le_bytes())
            .unwrap();
    }
    [command, at, 128, 0, 0]
}

#[test]
fn a_message_needs_room_for_its_text() {
    let mut e = env();
    let queue = e.call(MSGGET, [0, 0o600, 0, 0, 0]) as u64;
    e.m.write(GuestAddr(AT), &1u64.to_le_bytes()).unwrap();
    assert_eq!(
        both(&mut e, MSGSND, [queue, AT, 4000, NOWAIT, 0]),
        (ENOMEM, 0)
    );
    let copy = [queue, AT + 0x8000, 4000, 0, NOWAIT | MSG_COPY];
    assert_eq!(both(&mut e, MSGRCV, copy), (ENOMEM, 4000));
    // The message is still there, once.
    let take = [queue, AT + 0x8000, 4000, 0, NOWAIT];
    assert_eq!(e.call(MSGRCV, take), 4000);
    assert_eq!(e.call(MSGRCV, take), -42);
}

#[test]
fn a_message_is_read_whole_across_pieces() {
    let mut e = env();
    sysctl(&mut e, "/proc/sys/kernel/msgmax", "2147483647");
    sysctl(&mut e, "/proc/sys/kernel/msgmnb", "2147483647");
    let queue = e.call(MSGGET, [0, 0o600, 0, 0, 0]) as u64;
    let text: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
    e.m.write(GuestAddr(AT), &1u64.to_le_bytes()).unwrap();
    e.m.write(GuestAddr(AT + 8), &text).unwrap();
    assert_eq!(e.call(MSGSND, [queue, AT, 70_000, NOWAIT, 0]), 0);
    e.m.write(GuestAddr(AT), &[0; 70_008]).unwrap();
    assert_eq!(e.call(MSGRCV, [queue, AT, 70_000, 0, NOWAIT]), 70_000);
    let mut got = vec![0; 70_000];
    e.m.read(GuestAddr(AT + 8), &mut got).unwrap();
    assert!(got == text);
    // One that cannot be read to its end.
    assert_eq!(e.call(MSGSND, [queue, AT, 1 << 26, NOWAIT, 0]), EFAULT);
}

#[test]
fn semaphores_and_their_operations_need_room() {
    let mut e = env();
    let (none, set) = both(&mut e, SEMGET, [0, 300, 0o600, 0, 0]);
    assert_eq!(none, ENOMEM);
    let set = set as u64;
    assert!(set < 1 << 31, "{set:#x}");
    e.m.write(GuestAddr(AT), &[1, 0].repeat(600)).unwrap();
    assert_eq!(both(&mut e, SEMCTL, [set, 0, GETALL, AT + 0x8000, 0]).1, 0);
    MOST.set(500);
    let refused = [GETALL, SETALL].map(|command| e.call(SEMCTL, [set, 0, command, AT, 0]));
    MOST.set(usize::MAX);
    assert_eq!(refused, [ENOMEM; 2]);
    assert_eq!(e.call(SEMCTL, [set, 0, SETALL, AT, 0]), 0);
    // 200 operations that take nothing away, then one that is undone, for
    // which each semaphore has an adjustment.
    let op = |number: u16, change: i16, flags: u16| {
        [
            number.to_le_bytes(),
            change.to_le_bytes(),
            flags.to_le_bytes(),
        ]
        .concat()
    };
    let ops: Vec<u8> = (0..200).flat_map(|n| op(n, 1, 0)).collect();
    e.m.write(GuestAddr(AT), &ops).unwrap();
    assert_eq!(both(&mut e, SEMOP, [set, AT, 200, 0, 0]), (ENOMEM, 0));
    e.m.write(GuestAddr(AT), &op(7, 1, SEM_UNDO)).unwrap();
    assert_eq!(both(&mut e, SEMOP, [set, AT, 1, 0, 0]), (ENOMEM, 0));
    // What was refused changed nothing: 1, and 1 and 1 more.
    assert_eq!(e.call(SEMCTL, [set, 7, 12, 0, 0]), 3);
}

/// Whatever `kernel.sem` allows, Linux makes no room past `INT_MAX` bytes:
/// before it reads the operations and before it looks for their set. The
/// answers for `semop` are Linux 7.4's too, but no guest asks them, as a
/// kernel that is asked for so much warns in its log and is tainted.
#[test]
fn a_set_or_a_call_past_int_max_bytes_has_no_room() {
    let mut e = env();
    sysctl(
        &mut e,
        "/proc/sys/kernel/sem",
        "2147483647 2147483647 2147483647 32000",
    );
    for count in [1 << 25, i32::MAX as u64] {
        assert_eq!(e.call(SEMGET, [0, count, 0o600, 0, 0]), ENOMEM, "{count}");
    }
    let set = e.call(SEMGET, [0, 1, 0o600, 0, 0]) as u64;
    for (count, expected) in [
        (1000, EFAULT),
        (357_913_942, ENOMEM),
        (i32::MAX as u64, ENOMEM),
    ] {
        for set in [set, u64::MAX] {
            let got = e.call(SEMOP, [set, NOWHERE, count, 0, 0]);
            assert_eq!(got, expected, "{count}");
        }
    }
}

#[test]
fn a_maps_values_need_room() {
    let mut e = env();
    let array = |e: &mut Env, size, entries| {
        let create = bpf(e, 0, &[(0, 2), (4, 4), (8, size), (12, entries)]);
        let fd = e.call(BPF, create);
        assert!(fd >= 0, "{fd}");
        fd as u32
    };
    let small = array(&mut e, 4000, 1);
    let (key, value) = ((AT + 0x10000) as u32, AT as u32);
    let update = bpf(&mut e, 2, &[(0, small), (8, key), (16, value)]);
    assert_eq!(both(&mut e, BPF, update), (ENOMEM, 0));
    // A gigabyte a value, of which only what is written takes memory, but a
    // lookup takes it all, where it can write anything: it asks that first.
    let large = array(&mut e, 1 << 30, 2);
    let looked_up = [NOWHERE as u32, value].map(|to| {
        let lookup = bpf(&mut e, 1, &[(0, large), (8, key), (16, to)]);
        MOST.set(1 << 20);
        let result = e.call(BPF, lookup);
        MOST.set(usize::MAX);
        result
    });
    assert_eq!(looked_up, [EFAULT, ENOMEM]);
    // It has pages, and still no mapping without `BPF_F_MMAPABLE`.
    let map = [0, 4096, 3, 1, u64::from(large), 0];
    assert_eq!(e.call6(MMAP, map), EINVAL);
}

/// A lookup reads the value whole before it writes any of it, as it may write
/// it into a mapping of the same array.
#[test]
fn a_lookup_into_its_own_array_gives_the_value_it_had() {
    const HALF: usize = 0x10000;
    let mut e = env();
    let size = 2 * HALF as u32;
    let create = bpf(
        &mut e,
        0,
        &[(0, 2), (4, 4), (8, size), (12, 2), (16, 1 << 10)],
    );
    let fd = e.call(BPF, create);
    assert!(fd >= 0, "{fd}");
    let map = e.call6(MMAP, [0, 4 * HALF as u64, 3, 1, fd as u64, 0]);
    assert!(map > 0, "{map}");
    let map = map as u64;
    for (at, byte) in [1, 2, 3, 4].into_iter().enumerate() {
        let half = GuestAddr(map + (at * HALF) as u64);
        e.m.write(half, &vec![byte; HALF]).unwrap();
    }
    let key = (AT + 0x10000) as u32;
    let to = map + HALF as u64;
    let lookup = bpf(
        &mut e,
        1,
        &[
            (0, fd as u32),
            (8, key),
            (16, to as u32),
            (20, (to >> 32) as u32),
        ],
    );
    assert_eq!(e.call(BPF, lookup), 0);
    let mut got = vec![0; 4 * HALF];
    e.m.read(GuestAddr(map), &mut got).unwrap();
    let halves: Vec<_> = got
        .chunks(HALF)
        .map(|half| (half[0], half[HALF - 1]))
        .collect();
    assert_eq!(halves, [(1, 1), (1, 1), (2, 2), (4, 4)]);
}
