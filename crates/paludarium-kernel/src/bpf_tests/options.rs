//! What a BPF file system makes of its mount options, pinned in
//! `options.txt`: for each value `fsconfig`'s result and the line it logs,
//! and what mountinfo shows of a mount made with it. A line that starts
//! with `inside` is what root of another user namespace is told, where it
//! is not what root of the first is.
//!
//! The lines say that a change to the code changes nothing a program sees,
//! not that Linux does the same: `bpf.c`'s cases are compared with it.
//!
//! `PALUDARIUM_BLESS=1 cargo test -p paludarium-kernel bpf_tests::options`
//! writes the file anew.
use std::fmt::Write as _;

use super::*;

const PATH: u64 = DATA + 0xa00;
const KIND: u64 = DATA + 0xa20;
const KEY: u64 = DATA + 0xa40;
const VALUE: u64 = DATA + 0xa80;
const LINE: u64 = DATA + 0xc00;

const MASKS: [&str; 4] = [
    "delegate_cmds",
    "delegate_maps",
    "delegate_progs",
    "delegate_attachs",
];

struct Run {
    k: Kernel,
    t: Thread,
    m: AddressSpace,
}

impl Run {
    /// Root with a directory to mount on, in a user namespace of its own
    /// where `inside`.
    fn new(inside: bool) -> Self {
        let (k, t, m) = setup();
        let mut run = Self { k, t, m };
        run.put(KIND, "bpf");
        run.put(PATH, "/pins");
        assert_eq!(run.call(83, [PATH, 0o755, 0, 0, 0, 0]), 0);
        if inside {
            // CLONE_NEWUSER and CLONE_NEWNS.
            assert_eq!(run.call(272, [0x1002_0000, 0, 0, 0, 0, 0]), 0);
            // The first's root is its root; its groups are none of the first's.
            let map = run.put(KEY, "/proc/self/uid_map");
            let fd = run.call(2, [map, 1, 0, 0, 0, 0]);
            assert!((fd as i64) >= 0);
            let one = run.put(VALUE, "0 0 1");
            assert_eq!(run.call(1, [fd, one, 5, 0, 0, 0]), 5);
            assert_eq!(run.call(3, [fd, 0, 0, 0, 0, 0]), 0);
        }
        run
    }
    fn put(&self, at: u64, text: &str) -> u64 {
        self.m
            .write(GuestAddr(at), format!("{text}\0").as_bytes())
            .unwrap();
        at
    }
    fn call(&mut self, number: u64, args: [u64; 6]) -> u64 {
        syscall(&mut self.k, &mut self.t, &self.m, number, args)
    }
    /// `fsconfig`'s result and its line, for `key` with `value` or as a flag.
    fn asked(&mut self, key: &str, value: Option<&str>) -> String {
        let fd = self.call(430, [KIND, 0, 0, 0, 0, 0]);
        assert!((fd as i64) >= 0);
        self.put(KEY, key);
        let (command, value) = match value {
            Some(value) => (1, self.put(VALUE, value)),
            None => (0, 0),
        };
        let mut said = match self.call(431, [fd, command, KEY, value, 0, 0]) as i64 {
            0 => "ok".to_owned(),
            e => e.to_string(),
        };
        let read = self.call(0, [fd, LINE, 256, 0, 0, 0]) as i64;
        if read > 0 {
            let mut line = vec![0; read as usize];
            self.m.read(GuestAddr(LINE), &mut line).unwrap();
            write!(said, " {}", String::from_utf8(line).unwrap().trim_end()).unwrap();
        }
        assert_eq!(self.call(3, [fd, 0, 0, 0, 0, 0]), 0);
        said
    }
    /// What mountinfo shows of a mount with `options`, or the errno.
    fn mounted(&mut self, options: &str) -> String {
        self.put(VALUE, options);
        let made = self.call(165, [KIND, PATH, KIND, 0, VALUE, 0]) as i64;
        if made != 0 {
            return made.to_string();
        }
        let mounts = self.k.files.fs().mounts().into_iter();
        let shown = mounts
            .filter(|mount| mount.path == b"/pins")
            .map(|mount| format!("{:?}", mount.super_options))
            .next_back()
            .unwrap();
        assert_eq!(self.call(166, [PATH, 0, 0, 0, 0, 0]), 0);
        shown
    }
}

fn random(seed: &mut u64) -> u64 {
    *seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let z = (*seed ^ (*seed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Each key with each value it is tried with, `None` as a flag.
fn values() -> Vec<(&'static str, Option<String>)> {
    let mut out = vec![];
    for key in MASKS {
        out.push((key, None));
        // A name of each enum, its own and another's, in any case and with
        // its prefix; names with two values and values with two names.
        for value in [
            "",
            ":",
            "any",
            "ANY",
            "any:",
            ":any",
            "any:1",
            "1:any",
            "0",
            "0x0",
            "0:0",
            "010",
            "8",
            "-1",
            "+1",
            "1 ",
            " 1",
            "1\n",
            "0x",
            "0x1g",
            "08",
            "1:2:4",
            "1:",
            ":1",
            "1::2",
            "18446744073709551615",
            "18446744073709551616",
            "1:0x10000000000000000",
            "unspec",
            "Map_Create",
            "BPF_MAP_CREATE",
            "map_create:nothing",
            "nothing:map_create",
            "map_create:prog_load:0x2",
            "0x2:map_create",
            "prog_test_run",
            "prog_run",
            "common_attrs",
            "array",
            "ARRAY:hash",
            "MAP_TYPE_ARRAY",
            "bpf_map_type_array",
            "cgroup_storage",
            "cgroup_storage_deprecated",
            "percpu_cgroup_storage_deprecated",
            "xdp",
            "prog_type_xdp",
            "sk_skb",
            "cgroup_inet_ingress",
            "trace_fsession_multi",
            "__max_bpf_cmd",
            "max_bpf_cmd",
        ] {
            out.push((key, Some(value.to_owned())));
        }
        out.extend((0..64).map(|bit| (key, Some(format!("{:#x}", 1u64 << bit)))));
        // All there are but one, and all of them.
        out.extend((30..64).map(|bits| (key, Some(format!("{:#x}", (1u64 << bits) - 1)))));
        let mut seed = 7;
        for _ in 0..20 {
            let mask = random(&mut seed) & random(&mut seed);
            out.push((key, Some(format!("{mask:#x}"))));
        }
    }
    for key in [
        "uid", "gid", "mode", "source", "ro", "rw", "sync", "other", "delegate",
    ] {
        out.push((key, None));
        for value in [
            "",
            "0",
            "5",
            "0x10",
            "010",
            "8",
            "0777",
            "1777",
            "7777",
            "37777",
            "-1",
            "x",
            "5x",
            "4294967294",
            "4294967295",
            "4294967296",
        ] {
            out.push((key, Some(value.to_owned())));
        }
    }
    out
}

#[test]
fn mount_options_are_taken_and_shown_as_they_were() {
    let (mut first, mut inside) = (Run::new(false), Run::new(true));
    let mut lines = String::new();
    for (key, value) in values() {
        let option = match &value {
            Some(value) => format!("{key}={value}"),
            None => key.to_owned(),
        };
        let [first, inside] = [&mut first, &mut inside].map(|run| {
            let asked = run.asked(key, value.as_deref());
            format!("{option:?}: {asked}, {}", run.mounted(&option))
        });
        writeln!(lines, "{first}").unwrap();
        if inside != first {
            writeln!(lines, "inside {inside}").unwrap();
        }
    }
    // More than one option: the masks add up, the other values do not.
    for options in [
        "delegate_cmds=1,delegate_cmds=2",
        "delegate_cmds=1,delegate_cmds=0",
        "delegate_cmds=1,delegate_cmds=nothing",
        "delegate_attachs=1,delegate_progs=1,delegate_maps=1,delegate_cmds=1",
        "mode=700,gid=6,uid=5,delegate_maps=any",
        "uid=5,uid=0,gid=1,gid=2,mode=1,mode=2",
        "source=a,source=b",
        "ro,rw,sync,dirsync",
        "delegate_cmds=1,uid=x",
        "uid=x,delegate_cmds=1",
    ] {
        writeln!(lines, "{options:?}: {}", first.mounted(options)).unwrap();
    }
    if std::env::var_os("PALUDARIUM_BLESS").is_some() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/bpf_tests/options.txt");
        std::fs::write(path, &lines).unwrap();
        return;
    }
    let pinned = include_str!("options.txt");
    for (was, is) in pinned.lines().zip(lines.lines()) {
        assert_eq!(is, was);
    }
    assert_eq!(lines.lines().count(), pinned.lines().count());
}
