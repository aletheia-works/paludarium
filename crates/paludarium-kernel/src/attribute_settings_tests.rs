//! Changes, attributes and access of an open file of `/proc/sys`, by its
//! descriptor and by its link, and a read and a write of it, once what it was opened in is another's or
//! gone: the rows of `attribute_settings.txt`, which are Linux 7.4's answers
//! as the guest `attributes` prints them.
#![allow(clippy::unwrap_used)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const OUT: u64 = 0x60_4000;
const NOBODY: u64 = 65534;
const CWD: u64 = -100i64 as u64;
const NEWNET: u64 = 0x4000_0000;

/// Each file, and whether it is of the network namespace made for the test:
/// root sets the time of those alone.
const FILES: [(&str, bool); 14] = [
    ("net", false),
    ("net/ipv4", true),
    ("net/ipv4/ip_forward", true),
    ("net/ipv4/conf/va", true),
    ("net/ipv4/conf/va/forwarding", true),
    ("net/ipv4/neigh/va/app_solicit", true),
    ("user", false),
    ("user/max_net_namespaces", false),
    ("kernel", false),
    ("kernel/hostname", false),
    ("kernel/shmmax", false),
    ("kernel/pid_max", false),
    ("kernel/threads-max", false),
    ("fs/mqueue/msg_max", false),
];

fn message(e: &mut Env, kind: u32, body: &[u32]) {
    let netlink = e.call(41, [16, 3, 0, 0, 0]) as u64;
    let size = 16 + 4 * body.len() as u32;
    let bytes: Vec<u8> = [size, kind, 1, 0]
        .iter()
        .chain(body)
        .flat_map(|v| v.to_le_bytes())
        .collect();
    e.m.write(GuestAddr(OUT), &bytes).unwrap();
    let sent = e.call(1, [netlink, OUT, size.into(), 0, 0]);
    assert_eq!(sent, i64::from(size));
    // The socket keeps its network namespace.
    assert_eq!(e.call(3, [netlink, 0, 0, 0, 0]), 0);
}

/// Whether the file of a row is no namespace's that the test made.
fn machines(label: &str) -> bool {
    let (state, path) = label.split_once(" ").unwrap();
    let path = path.rsplit(' ').next().unwrap();
    let made = matches!(state, "unmapped" | "owner" | "nested" | "unkept")
        && [
            "user/max_net_namespaces",
            "kernel/shmmax",
            "fs/mqueue/msg_max",
        ]
        .contains(&path);
    !made && !path.starts_with("net/")
}

/// The lines of one file.
fn rows(e: &mut Env, lines: &mut Vec<String>, label: &str, times: bool, fds: (u64, Option<u64>)) {
    let (fd, written) = fds;
    let none = u64::from(u32::MAX);
    let given: Vec<u8> = [1_000_000_001u64, 5, 1_000_000_002, 6]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    let (user, plain) = (e.put(1, "user.t"), e.put(2, "plain"));
    let (empty, link) = (e.put(3, ""), e.put(0, &format!("/proc/self/fd/{fd}")));
    // Each call's numbers by the descriptor and by a path.
    for (way, file, calls) in [
        ("fd", fd, [91, 93, 193, 190, 199]),
        ("link", link, [90, 92, 191, 188, 197]),
    ] {
        let [chmod, chown, get, set, remove] = calls;
        let mode = e.call(chmod, [file, 0o644, 0, 0, 0]);
        let mut owners = String::new();
        for (uid, gid) in [(none, none), (0, 0), (1, 2)] {
            // The guest does not ask this of the machine's own files, which
            // get a new change time from it.
            if uid == none && machines(label) {
                owners += "/-";
                continue;
            }
            owners += &format!("/{}", e.call(chown, [file, uid, gid, 0, 0]));
        }
        let times = if times {
            let (at, path) = if way == "fd" { (fd, 0) } else { (CWD, link) };
            let now = e.call(280, [at, path, 0, 0, 0]);
            e.m.write(GuestAddr(OUT), &given).unwrap();
            format!("{now}/{}", e.call(280, [at, path, OUT, 0, 0]))
        } else {
            "-/-".into()
        };
        let got = e.call(get, [file, user, OUT, 64, 0]);
        let bare = e.call(set, [file, plain, plain, 3, 0]);
        let named = e.call(set, [file, user, plain, 3, 0]);
        let dropped = e.call(remove, [file, user, 0, 0, 0]);
        let may = [4, 2].map(|mode| {
            if way == "fd" {
                e.call(439, [fd, empty, mode, 0x1000, 0])
            } else {
                e.call(21, [link, mode, 0, 0, 0])
            }
        });
        lines.push(format!(
            "{label} {way}: {mode}{owners} {times} {got}/{bare}/{named}/{dropped} {}/{}",
            may[0], may[1]
        ));
    }
    let read = e.call(17, [fd, OUT, 63, 0, 0]);
    let mut line = format!(
        "{label} read: {}",
        if read < 0 { read } else { (read > 0).into() }
    );
    if let Some(written) = written {
        let one = e.put(4, "1");
        let count = e.call(1, [written, one, 1, 0, 0]);
        line += &format!(" write {}", if count == 1 { 0 } else { count });
    }
    lines.push(line);
}

/// Makes the caller nobody, who may write its own `uid_map`.
fn become_nobody(e: &mut Env) {
    for call in [119, 117] {
        assert_eq!(e.call(call, [NOBODY, NOBODY, NOBODY, 0, 0]), 0);
    }
    // PR_SET_DUMPABLE.
    assert_eq!(e.call(157, [4, 1, 0, 0, 0]), 0);
}
fn map(e: &mut Env, file: &str, line: &str) {
    let map = e.on(2, &format!("/proc/self/{file}"), [1, 0]) as u64;
    let text = e.put(2, line);
    let size = line.len() as u64;
    assert_eq!(e.call(1, [map, text, size, 0, 0]), size as i64);
}

fn state(name: &str) -> Vec<String> {
    // The user, network, IPC and UTS namespaces.
    const NEW: [u64; 5] = [0x5c00_0000, 0, 0, 0, 0];
    let mut e = Env::new();
    let root_there = matches!(name, "unmapped" | "owner" | "nested" | "unkept");
    if root_there {
        become_nobody(&mut e);
        assert_eq!(e.call(272, NEW), 0);
        if name != "unmapped" {
            map(&mut e, "uid_map", "0 65534 1");
        }
        // A caller without a group there makes no other user namespace.
        if matches!(name, "nested" | "unkept") {
            map(&mut e, "setgroups", "deny");
            map(&mut e, "gid_map", "0 65534 1");
        }
    } else {
        assert_eq!(e.call(272, [NEWNET, 0, 0, 0, 0]), 0);
    }
    // RTM_NEWLINK of `va`, a veth whose other end is `vb`.
    let (va, vb, label) = (0x6176, 0x6276, 3 << 16 | 7);
    #[rustfmt::skip]
    let made = [
        0, 1000, 0, 0, label, va, 18 << 16 | 48, 1 << 16 | 9, 0x6874_6576, 0,
        2 << 16 | 32, 1 << 16 | 28, 0, 1001, 0, 0, label, vb,
    ];
    message(&mut e, 0x0601_0010, &made);
    let mut open = |path: &str, flags| {
        let fd = e.on(2, path, [flags, 0]);
        assert!(fd >= 0, "{path}: {fd}");
        fd as u64
    };
    let fds = FILES.map(|(path, _)| open(&format!("/proc/sys/{path}"), 0));
    let written = open("/proc/sys/net/ipv4/conf/va/forwarding", 2);
    if name != "ended" {
        open("/proc/self/ns/net", 0);
    }
    if name != "unkept" {
        open("/proc/self/ns/ipc", 0);
    }
    match name {
        "left" | "ended" => assert_eq!(e.call(272, [NEWNET, 0, 0, 0, 0]), 0),
        // RTM_DELLINK of `va`.
        "removed" => message(&mut e, 0x0001_0011, &[0, 1000, 0, 0]),
        // The mount, UTS, IPC and PID namespaces.
        "spaces" => assert_eq!(e.call(272, [0x2c02_0000, 0, 0, 0, 0]), 0),
        "unmapped" => map(&mut e, "uid_map", "0 65534 1"),
        "nested" | "unkept" => {
            assert_eq!(e.call(272, NEW), 0);
            map(&mut e, "uid_map", "0 0 1");
        }
        _ => {}
    }
    let mut lines = Vec::new();
    let user = matches!(name, "user" | "mapped");
    for who in ["root", "nobody"] {
        if who == "root" && (user || root_there) {
            continue;
        }
        if who == "nobody" && !root_there {
            become_nobody(&mut e);
            if user {
                assert_eq!(e.call(272, NEW), 0);
            }
            if name == "mapped" {
                map(&mut e, "uid_map", "0 65534 1");
            }
        }
        for (i, (path, own)) in FILES.into_iter().enumerate() {
            let own = own || who == "nobody";
            let written = (i == 4).then_some(written);
            rows(
                &mut e,
                &mut lines,
                &format!("{name} {who} {path}"),
                own,
                (fds[i], written),
            );
        }
    }
    lines
}

#[test]
fn an_open_setting_answers_as_linux_does_wherever_the_caller_is() {
    let mut got = Vec::new();
    for name in [
        "here", "left", "removed", "ended", "spaces", "user", "mapped", "unmapped", "owner",
        "nested", "unkept",
    ] {
        got.extend(state(name));
    }
    if let Some(to) = std::env::var_os("ATTRIBUTE_SETTINGS") {
        std::fs::write(to, got.join("\n") + "\n").unwrap();
    }
    let linux: Vec<&str> = include_str!("attribute_settings.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(got.len(), linux.len());
    let wrong: Vec<String> = got
        .iter()
        .zip(linux)
        .filter(|(here, linux)| here != linux)
        .map(|(here, linux)| format!("Linux {linux}\n here {here}"))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The first IPC namespace never ends, though no task is left in it.
#[test]
fn an_open_setting_of_the_first_ipc_namespace_stays() {
    let mut e = Env::new();
    let open = ["kernel/shmmax", "fs/mqueue/msg_max"]
        .map(|path| e.on(2, &format!("/proc/sys/{path}"), [0, 0]) as u64);
    // CLONE_NEWIPC.
    assert_eq!(e.call(272, [0x0800_0000, 0, 0, 0, 0]), 0);
    let read = open.map(|fd| e.call(0, [fd, OUT, 64, 0, 0]));
    assert!(read.iter().all(|read| *read > 1), "{read:?}");
}
