//! Which keys an LRU hash gives up, pinned in `evictions.txt` operation by
//! operation, so that a change that chooses another key shows where it does.
//!
//! An operation is a letter and its key: `s` sets, `n` sets a new key only,
//! `e` a key there is only, `d` deletes, `p` is a program's lookup and `g`
//! the system call's; `P` is a program's lookup of every key and `D` the
//! deletion of every key. After it are `!` and an errno, and `-` and the
//! keys given up. Of a large hash only the operations that give up keys are
//! there, each after its number.
//!
//! The lines say that a change to the code changes nothing a program sees,
//! not that Linux does the same: `bpf.c`'s `bpf-lru` is compared with it.
//!
//! `PALUDARIUM_BLESS=1 cargo test -p paludarium-kernel bpf::evictions`
//! writes the file anew.
#![allow(clippy::unwrap_used)]
use std::collections::BTreeSet;
use std::fmt::Write as _;

use super::*;

/// The keys it holds, in order.
fn held(lru: &Lru) -> BTreeSet<u32> {
    let key = |key: &Vec<u8>| u32::from_le_bytes(key[..].try_into().unwrap());
    lru.table.keys().map(key).collect()
}

/// `keys` with runs of them shortened.
fn runs(keys: impl Iterator<Item = u32>) -> String {
    let mut runs: Vec<(u32, u32)> = vec![];
    for key in keys {
        match runs.last_mut() {
            Some((_, last)) if *last + 1 == key => *last = key,
            _ => runs.push((key, key)),
        }
    }
    let one = |&(first, last): &(u32, u32)| match last - first {
        0 => first.to_string(),
        _ => format!("{first}..{last}"),
    };
    runs.iter().map(one).collect::<Vec<_>>().join(",")
}

/// Every element on the lists of keys in use holds a key, which the table
/// finds it by, and no other does: so whatever is chosen can be given up.
fn every_element_in_use_holds_its_key(lru: &Lru) {
    for (i, &(list, _)) in lru.on.iter().enumerate() {
        let holds = lru.table.get(&lru.keys[i]) == Some(&i);
        let used = matches!(list, List::Active | List::Inactive | List::Pending);
        assert_eq!(holds, used, "element {i} on {list:?}");
        assert_eq!(lru.values[i].is_some(), used, "element {i} on {list:?}");
    }
}

/// How often each operation is done, out of 16, in the order `snedpg`.
const MIXES: [(&str, [u64; 6]); 3] = [
    ("mixed", [6, 2, 1, 2, 4, 1]),
    ("read", [4, 0, 0, 1, 10, 1]),
    ("replaced", [5, 3, 6, 1, 1, 0]),
];

fn trace(lines: &mut String, max_entries: u32, cpus: u64, per_cpu: bool, mix: usize) {
    let (name, odds) = MIXES[mix];
    let kind = if per_cpu { "own lists" } else { "common" };
    writeln!(lines, "{kind}, {max_entries} entries, {cpus} CPUs, {name}").unwrap();
    let mut lru = Lru::new(max_entries, cpus, per_cpu);
    let large = max_entries > 100;
    let holds = if per_cpu {
        max_entries / cpus as u32
    } else {
        max_entries
    };
    let span = u64::from(holds + holds / 2 + 2);
    let mut seed = u64::from(max_entries) << 16 | cpus << 8 | mix as u64;
    let mut random = move || {
        seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (seed ^ (seed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    let mut line = String::new();
    for step in 1..=if large { 1500 } else { 240 } {
        let before = held(&lru);
        let mut odd = random() % 16;
        let op = odds.iter().position(|&n| {
            let here = odd < n;
            odd = odd.wrapping_sub(n);
            here
        });
        // A hash fills in order first.
        let filling = large && step <= holds;
        let (op, key) = if filling {
            (Some(0), step)
        } else {
            (op, (random() % span) as u32)
        };
        let bytes = key.to_le_bytes();
        let mut gone = None;
        let (letter, done) = match (step % if large { 400 } else { 60 }, op.unwrap()) {
            // Every key referenced, and every one deleted.
            (50, _) if !filling => {
                for key in &before {
                    lru.reference(&key.to_le_bytes()).unwrap();
                }
                ('P', Ok(()))
            }
            (0, _) if !filling && step % 180 == 0 => {
                for key in &before {
                    lru.delete(&key.to_le_bytes()).unwrap();
                }
                assert!(held(&lru).is_empty());
                line.push_str("D ");
                continue;
            }
            (_, 0) => ('s', lru.update(&bytes, cell(vec![1]), 0)),
            (_, 1) => ('n', lru.update(&bytes, cell(vec![1]), NOEXIST)),
            (_, 2) => ('e', lru.update(&bytes, cell(vec![1]), EXIST)),
            (_, 3) => {
                gone = Some(key);
                ('d', lru.delete(&bytes).map(|_| ()))
            }
            (_, 4) => ('p', lru.reference(&bytes).map(|_| ()).ok_or(Errno::ENOENT)),
            _ => ('g', lru.get(&bytes).map(|_| ()).ok_or(Errno::ENOENT)),
        };
        if !large || step % 16 == 0 {
            every_element_in_use_holds_its_key(&lru);
        }
        let after = held(&lru);
        let lost = runs(
            before
                .difference(&after)
                .copied()
                .filter(|&k| Some(k) != gone),
        );
        if large && lost.is_empty() {
            continue;
        }
        if large {
            write!(line, "{step}:").unwrap();
        }
        line.push(letter);
        if letter != 'P' {
            write!(line, "{key}").unwrap();
        }
        if let Err(e) = done {
            write!(line, "!{}", e.0).unwrap();
        }
        if !lost.is_empty() {
            write!(line, "-{lost}").unwrap();
        }
        line.push(' ');
        if line.len() > 90 {
            writeln!(lines, "{}", line.trim_end()).unwrap();
            line.clear();
        }
    }
    if !line.is_empty() {
        writeln!(lines, "{}", line.trim_end()).unwrap();
    }
}

#[test]
fn an_lru_hash_gives_up_the_keys_it_did() {
    let mut lines = String::new();
    let common = [1, 2, 4, 16, 255, 256, 257, 300];
    let shapes = common
        .iter()
        .flat_map(|&n| [1, 2, 4].map(|cpus| (n, cpus, false)))
        .chain([1, 3, 4, 5, 8, 9, 40].map(|n| (n, 1, true)))
        .chain([(8, 2, true), (40, 4, true)]);
    for (max_entries, cpus, per_cpu) in shapes {
        for mix in 0..MIXES.len() {
            trace(&mut lines, max_entries, cpus, per_cpu, mix);
        }
    }
    if std::env::var_os("PALUDARIUM_BLESS").is_some() {
        std::fs::write("src/bpf/evictions.txt", &lines).unwrap();
        return;
    }
    let pinned = include_str!("evictions.txt");
    for (was, is) in pinned.lines().zip(lines.lines()) {
        assert_eq!(is, was);
    }
    assert_eq!(lines.lines().count(), pinned.lines().count());
}
