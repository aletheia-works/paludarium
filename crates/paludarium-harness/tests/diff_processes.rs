#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::time::Duration;

use paludarium_harness::bounded::bounded;

#[test]
fn runner_ready() {
    let platform = (
        std::env::consts::OS.to_owned(),
        std::env::consts::ARCH.to_owned(),
    );
    assert_eq!(
        platform,
        ("linux".to_owned(), "x86_64".to_owned()),
        "processes native oracle requires x86-64 Linux; unsupported platform is not a zero-test PASS"
    );
    assert!(
        std::process::Command::new("musl-gcc")
            .arg("--version")
            .status()
            .unwrap()
            .success()
    );
    let status = std::process::Command::new("timeout")
        .args(["--kill-after=1s", "0.1s", "sleep", "2"])
        .status()
        .unwrap();
    assert_eq!(
        status.code(),
        Some(124),
        "watchdog must interrupt blocked guests"
    );
    bounded("runner_ready", Duration::from_secs(60), || {});
}

/// `cases!` below is the only list of the process cases. Its entries are
/// sorted by test name, and no test name or (mode, guest) is there twice; every
/// line of it is an entry or a comment, so that none is read past. An entry
/// marked `latest` has a comment above it, and the test prints their names.
/// A case whose mode has a guest of its own runs that guest.
/// `mise run test` runs this one by its name, on every OS.
#[test]
fn cases_are_listed_once_in_order() {
    let source = include_str!("diff_processes.rs");
    let list = source
        .split_once("    cases!(\n")
        .expect("no `    cases!(` line")
        .1
        .split_once("\n    );\n")
        .expect("no `    );` line after `cases!(`")
        .0;
    // `name => ("mode", "binary"),`, or `..., root),`, `..., latest),` or both.
    let parse = |line: &'static str| {
        let (name, rest) = line.trim_start().split_once(" => (\"")?;
        let (mode, rest) = rest.split_once("\", \"")?;
        let (binary, marks) = rest.split_once('"')?;
        ["),", ", root),", ", latest),", ", root, latest),"]
            .contains(&marks)
            .then_some((name, (mode, binary)))
    };
    let mut latest = Vec::new();
    let mut above = "";
    for line in list.lines() {
        if !line.trim_start().starts_with("//") && line.ends_with(", latest),") {
            let name = parse(line).map_or(line, |(name, _)| name);
            assert!(
                above.trim_start().starts_with("//"),
                "{name}: the line above a `latest` case says what only Linux master has"
            );
            latest.push(name);
        }
        above = line;
    }
    println!(
        "{} cases must match only on the latest kernel: {}",
        latest.len(),
        latest.join(" ")
    );
    let entries: Vec<_> = list
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .map(|line| {
            parse(line).unwrap_or_else(|| panic!("a `cases!` line that is not an entry: {line:?}"))
        })
        .collect();
    assert!(entries.len() > 600, "{}", entries.len());
    for pair in entries.windows(2) {
        assert!(
            pair[0].0 < pair[1].0,
            "{} is not before {}",
            pair[0].0,
            pair[1].0
        );
    }
    let mut runs: Vec<_> = entries.iter().map(|(_, run)| *run).collect();
    runs.sort_unstable();
    for pair in runs.windows(2) {
        assert_ne!(pair[0], pair[1], "{:?} is there twice", pair[0]);
    }
    // `process` takes a mode it does not know for a plain fork and wait, so a
    // case of a guest of its own that named it would compare nothing else.
    let guests =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/guests/processes");
    let process = std::fs::read_to_string(guests.join("process.c")).unwrap();
    for (name, (mode, binary)) in entries {
        assert!(
            binary != "process"
                || !guests.join(format!("{mode}.c")).exists()
                || process.contains(&format!("\"{mode}\"")),
            "{name}: process.c has no mode {mode:?}, and {mode}.c never runs"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux {
    use paludarium::{Config, ExitStatus, Session, testing::RecordingHost};
    use paludarium_harness::bounded::{bounded, in_child};
    use paludarium_harness::{Outcome, TIMEOUT, compare, run_native_within, workspace_root};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    fn running_as_root() -> bool {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
    }

    /// The host's `kernel.perf_event_max_sample_rate` before the throttle
    /// case, written back when dropped if the case left another.
    struct SampleRate(String);

    impl SampleRate {
        const PATH: &str = "/proc/sys/kernel/perf_event_max_sample_rate";
        fn save() -> Self {
            Self(std::fs::read_to_string(Self::PATH).unwrap())
        }
    }

    impl Drop for SampleRate {
        fn drop(&mut self) {
            if std::fs::read_to_string(Self::PATH).is_ok_and(|now| now == self.0) {
                return;
            }
            let value = self.0.trim();
            let restored = if running_as_root() {
                std::fs::write(Self::PATH, value).is_ok()
            } else {
                std::process::Command::new("/usr/bin/sudo")
                    .args(["-n", "sysctl", "-q", "-w"])
                    .arg(format!("kernel.perf_event_max_sample_rate={value}"))
                    .status()
                    .is_ok_and(|status| status.success())
            };
            assert!(
                restored || std::thread::panicking(),
                "kernel.perf_event_max_sample_rate could not be put back to {value}"
            );
        }
    }

    /// The host's IPv6 neighbour table as `/proc/net/stat/ndisc_cache` tells
    /// it, summed over its CPUs' lines: its entries, in every namespace,
    /// and how many times it was forced to collect them (`neigh_forced_gc`),
    /// which deletes any namespace's unused `NUD_NOARP` and multicast
    /// neighbours. None where it cannot be read.
    fn ndisc_cache() -> Option<(u64, u64)> {
        let text = std::fs::read_to_string("/proc/net/stat/ndisc_cache").ok()?;
        let mut lines = text.lines();
        let names: Vec<&str> = lines.next()?.split_whitespace().collect();
        let entries = names.iter().position(|&n| n == "entries")?;
        let forced = names.iter().position(|&n| n == "forced_gc_runs")?;
        let mut runs = 0;
        let mut count = None;
        for line in lines {
            let fields: Vec<&str> = line.split_whitespace().collect();
            count = Some(u64::from_str_radix(fields.get(entries)?, 16).ok()?);
            runs += u64::from_str_radix(fields.get(forced)?, 16).ok()?;
        }
        Some((count?, runs))
    }

    /// The host's `fs.protected_hardlinks`, as the long-names case takes it
    /// for its emulated side, whatever it is: read and never written.
    fn protected_hardlinks() -> String {
        let path = "/proc/sys/fs/protected_hardlinks";
        let value = std::fs::read_to_string(path)
            .unwrap_or_else(|error| panic!("the long-names case reads {path}: {error}"));
        value.trim().to_owned()
    }

    /// The host's `fs.protected_hardlinks`, `fs.protected_fifos`,
    /// `fs.protected_regular` and `fs.protected_symlinks`, as the
    /// protected-names case takes them for its emulated side. They are the
    /// whole kernel's, so they are read and never written; systemd sets
    /// them. With one at 0 Linux refuses nothing for it, and the case would
    /// compare no refusal, so it fails there.
    fn protected_names() -> String {
        let values = [
            "protected_hardlinks",
            "protected_fifos",
            "protected_regular",
            "protected_symlinks",
        ]
        .map(|name| {
            let path = format!("/proc/sys/fs/{name}");
            let value = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("the protected-names case reads {path}: {error}"));
            (name, value.trim().to_owned())
        });
        let shown = values
            .each_ref()
            .map(|(name, value)| format!("fs.{name}={value}"))
            .join(" ");
        println!("protected-names: the host has {shown}");
        let off: Vec<_> = values
            .iter()
            .filter(|(_, value)| value == "0")
            .map(|(name, _)| format!("fs.{name}"))
            .collect();
        assert!(
            off.is_empty(),
            "the protected-names case needs {} to be 1 or more on the host, where it is 0, so \
             that Linux refuses what the case compares (the host has {shown})",
            off.join(" and ")
        );
        values.map(|(_, value)| value).join(" ")
    }

    /// Whether this is the kernel a `latest` case must match: the nightly
    /// job's (ci/latest-kernel/run-suites.sh says so).
    fn on_the_latest_kernel() -> bool {
        std::env::var_os("PALUDARIUM_LATEST_KERNEL").is_some()
    }

    /// Refuses a case that wrote nothing on Linux: its guest does not know the
    /// mode, or stopped before its first row, and both sides doing so alike
    /// would pass as a match. So would rows that a guest left out or empty for
    /// want of what they are about: it says
    /// `cut short:` on its standard error then, where no guest has its rows.
    fn ran_its_rows(native: &Outcome) -> Result<(), String> {
        let said = String::from_utf8_lossy(&native.stderr);
        if let Some(line) = said.lines().find(|line| line.starts_with("cut short:")) {
            return Err(format!("the guest left out rows on Linux: {line}"));
        }
        match native.status {
            ExitStatus::Exited(_) if native.stdout.is_empty() && native.stderr.is_empty() => {
                Err(format!(
                    "the guest wrote nothing on Linux ({:?}), so the case compares nothing: does \
                     the guest know its mode?",
                    native.status
                ))
            }
            _ => Ok(()),
        }
    }

    #[test]
    fn a_case_that_writes_nothing_is_refused() {
        let ran = |stdout: &str, stderr: &str, status| {
            ran_its_rows(&Outcome {
                stdout: stdout.into(),
                stderr: stderr.into(),
                status,
                elapsed: Duration::ZERO,
            })
        };
        for code in [0, 2] {
            let refused = ran("", "", ExitStatus::Exited(code)).unwrap_err();
            assert!(refused.contains(&format!("Exited({code})")), "{refused}");
            assert_eq!(ran("a", "", ExitStatus::Exited(code)), Ok(()));
            assert_eq!(ran("", "a", ExitStatus::Exited(code)), Ok(()));
        }
        // A signal that ends it is an outcome to compare.
        assert_eq!(ran("", "", ExitStatus::Signaled(11)), Ok(()));
        for code in [0, 1] {
            let refused = ran("a\n", "b\ncut short: c\n", ExitStatus::Exited(code)).unwrap_err();
            assert!(refused.ends_with("cut short: c"), "{refused}");
        }
        // A row may start so (`stale_code`), and a complaint have it later on.
        let row = ran(
            "cut short: a\n",
            "not cut short: b\n",
            ExitStatus::Exited(0),
        );
        assert_eq!(row, Ok(()));
    }

    /// Whether a `latest` case matches on an older kernel, or what is wrong
    /// with it: it must run to its end on both sides, as one that stops early
    /// shows nothing. It may match, as a distribution's kernel can have the
    /// change of master's: CI's runner images have different builds of one.
    fn matches_older_kernel(native: &Outcome, emulated: &Outcome) -> Result<bool, String> {
        for (side, outcome) in [("native", native), ("emulated", emulated)] {
            if outcome.status != ExitStatus::Exited(0) || !outcome.stderr.is_empty() {
                return Err(format!(
                    "a `latest` case must run to its end on this kernel too: {side} {:?}, stderr {:?}",
                    outcome.status,
                    String::from_utf8_lossy(&outcome.stderr)
                ));
            }
        }
        Ok(native.stdout == emulated.stdout)
    }

    /// The line that says a `latest` case matches on an older kernel: in
    /// GitHub Actions a warning, which the run's page shows.
    fn match_notice(test: &str, kernel: &str, actions: bool) -> String {
        let command = if actions {
            "::warning title=A `latest` case matches::"
        } else {
            ""
        };
        format!(
            "{command}{test} matches on Linux {kernel}, though marked `latest`; its mark comes \
             off once it matches on every runner image"
        )
    }

    #[test]
    fn latest_cases_may_match_on_an_older_kernel() {
        let outcome = |stdout: &str, stderr: &str, code| Outcome {
            stdout: stdout.into(),
            stderr: stderr.into(),
            status: ExitStatus::Exited(code),
            elapsed: Duration::ZERO,
        };
        let matches = |native, emulated| matches_older_kernel(&native, &emulated);
        assert_eq!(matches(outcome("a", "", 0), outcome("b", "", 0)), Ok(false));
        assert_eq!(matches(outcome("a", "", 0), outcome("a", "", 0)), Ok(true));
        // One that stops early is a failure, even where both sides say the same.
        let native = matches(outcome("a", "", 1), outcome("a", "", 1)).unwrap_err();
        assert!(native.contains("native Exited(1)"), "{native}");
        let emulated = matches(outcome("a", "", 0), outcome("a", "x", 0)).unwrap_err();
        assert!(emulated.contains("emulated Exited(0)"), "{emulated}");
        let notice = match_notice("linux::a_case", "7.0.0-1-aws", true);
        assert!(
            notice.starts_with("::warning title=A `latest` case matches::linux::a_case matches on Linux 7.0.0-1-aws,"),
            "{notice}"
        );
        let notice = match_notice("linux::a_case", "7.0.0-1-aws", false);
        assert!(notice.starts_with("linux::a_case matches on"), "{notice}");
    }

    fn case(test: &str, mode: &str, binary: &str, marks: &[&str]) {
        let as_root = marks.contains(&"root");
        let latest = marks.contains(&"latest");
        static FIXTURE: Mutex<()> = Mutex::new(());
        let _fixture = FIXTURE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = workspace_root().join("target/guests/processes");
        // The latest-kernel virtual machine runs some cases side by side,
        // each in a process of its own, with the guests built before.
        if !in_child() && std::env::var_os("PALUDARIUM_GUESTS_BUILT").is_none() {
            static BUILT: OnceLock<()> = OnceLock::new();
            BUILT.get_or_init(|| {
                assert!(
                    std::process::Command::new("bash")
                        .arg(workspace_root().join("tests/guests/processes/build.sh"))
                        .arg(&dir)
                        .status()
                        .unwrap()
                        .success()
                )
            });
        }
        // Linux writes the core the cases read only with the kernel's
        // default core_pattern, which CI sets.
        if mode == "core-dump"
            || mode == "exec-names"
            || mode == "rename-names"
            || mode == "chroot-names"
            || mode == "core-dump-faults"
            || mode == "core-mappings"
            || mode == "core-credentials"
            || mode == "ptrace-exit-core"
        {
            for (setting, wanted) in [("core_pattern", "core\n"), ("core_uses_pid", "0\n")] {
                let value = std::fs::read_to_string(format!("/proc/sys/kernel/{setting}"))
                    .unwrap_or_default();
                assert_eq!(
                    value, wanted,
                    "the {mode} case needs `sysctl kernel.core_pattern=core kernel.core_uses_pid=0`"
                );
            }
        }
        // The datagram case fills a queue to the kernel's default length,
        // which the emulator keeps; systemd raises it.
        if mode == "unix-datagram" {
            let value =
                std::fs::read_to_string("/proc/sys/net/unix/max_dgram_qlen").unwrap_or_default();
            assert_eq!(
                value, "10\n",
                "the unix-datagram case needs `sysctl net.unix.max_dgram_qlen=10`"
            );
        }
        // The buffer-most case fills buffers to the kernel's default limits.
        if mode == "buffer-most" {
            for limit in ["wmem_max", "rmem_max"] {
                let value = std::fs::read_to_string(format!("/proc/sys/net/core/{limit}"))
                    .unwrap_or_default();
                assert_eq!(
                    value, "4194304\n",
                    "the buffer-most case needs `sysctl net.core.{limit}=4194304`"
                );
            }
        }
        // The net-core-files case writes those files, which only the
        // machine's first network namespace lets it.
        if mode == "net-core-files" {
            use std::os::unix::fs::PermissionsExt;
            let bits = std::fs::metadata("/proc/sys/net/core/wmem_max")
                .map_or(0, |file| file.permissions().mode());
            assert_eq!(
                bits & 0o200,
                0o200,
                "the net-core-files case needs the machine's first network namespace"
            );
        }
        // The throttle case sets kernel.perf_event_max_sample_rate, which
        // is the whole kernel's, to 1 while it runs: only where the
        // workflow lets it (CI). The cases run one at a time (`FIXTURE`),
        // so no other perf case sees that value, and it is put back after
        // the case, should the case not have.
        let _sample_rate = (mode == "perf-throttle").then(|| {
            assert!(
                std::env::var_os("PALUDARIUM_PERF_SAMPLE_RATE_WRITES").is_some(),
                "the perf-throttle case sets the host's kernel.perf_event_max_sample_rate to 1 \
                 while it runs; it runs only where PALUDARIUM_PERF_SAMPLE_RATE_WRITES=1 lets \
                 it, as CI does"
            );
            SampleRate::save()
        });
        let seconds = if mode == "neighbour-ageing" { 150 } else { 60 };
        if !in_child() {
            paludarium_harness::wait_for_icmp_errors();
        }
        bounded(test, Duration::from_secs(seconds), || {
            let program = dir.join(binary);
            let self_path = program.to_str().unwrap().to_owned();
            let args = [mode.to_owned(), self_path.clone()];
            // The neighbour-ageing case waits out Linux's reachable time,
            // which may be 45 seconds.
            let limit = if mode == "neighbour-ageing" {
                Duration::from_secs(70)
            } else {
                TIMEOUT
            };
            // Read before Linux's side runs, which gets no such argument.
            let protected = (mode == "protected-names")
                .then(protected_names)
                .or_else(|| (mode == "long-names").then(protected_hardlinks));
            // A diagnosis, compared with nothing: whether the host's IPv6
            // neighbour table was forced to collect while Linux ran the case
            // whose own multicast neighbours that would delete.
            let watched = mode == "veth-ipv6-own-neighbours";
            let before = watched.then(ndisc_cache).flatten();
            // The ignored-start case starts with SIGINT and SIGQUIT ignored,
            // as a shell's `&` job does, and SIGPIPE: through `sh`'s
            // `trap ''`, which `exec` keeps, natively, and from the host
            // emulated.
            let native = if mode == "ignored-start" {
                let mut sh = vec![
                    "-c".to_owned(),
                    "trap '' INT QUIT PIPE; exec \"$0\" \"$@\"".to_owned(),
                    self_path.clone(),
                ];
                sh.extend(args.iter().cloned());
                run_native_within(std::path::Path::new("/bin/sh"), "sh", &sh, limit).unwrap()
            } else if as_root && !running_as_root() {
                let mut sudo = vec!["-n".to_owned(), self_path.clone()];
                sudo.extend(args.iter().cloned());
                run_native_within(std::path::Path::new("/usr/bin/sudo"), "sudo", &sudo, limit)
                    .unwrap()
            } else {
                run_native_within(&program, binary, &args, limit).unwrap()
            };
            if watched {
                eprintln!(
                    "{mode}: ndisc_cache (entries, forced_gc_runs) before {before:?}, after {:?}",
                    ndisc_cache()
                );
            }
            let bytes = std::fs::read(&program).unwrap();
            let mut arguments = vec![
                binary.as_bytes().to_vec(),
                mode.as_bytes().to_vec(),
                self_path.as_bytes().to_vec(),
            ];
            // The emulator's sysctls are Linux's defaults: the guest sets
            // them to the host's there, and only there.
            if let Some(values) = &protected {
                arguments.push(values.clone().into_bytes());
            }
            let config = Config::new(format!("/{binary}"), arguments)
                .with_file(format!("/{binary}"), bytes.clone())
                .with_file(self_path, bytes);
            // The dynamic cases find these where Linux does.
            let config = if mode == "dynamic-exec" {
                let path = dir.join("dynamic");
                config.with_file(
                    path.to_str().unwrap().to_owned(),
                    std::fs::read(&path).unwrap(),
                )
            } else {
                config
            };
            // glibc's files where Debian and Ubuntu have them, which CI is; on
            // another layout this case cannot find them.
            let config = if mode == "dynamic-glibc" {
                let beside = |name: &str| std::fs::read(dir.join(name)).unwrap();
                config
                    .with_file(
                        "/lib64/ld-linux-x86-64.so.2",
                        std::fs::read("/lib64/ld-linux-x86-64.so.2").unwrap(),
                    )
                    .with_file(
                        "/lib/x86_64-linux-gnu/libc.so.6",
                        std::fs::read("/lib/x86_64-linux-gnu/libc.so.6").unwrap(),
                    )
                    .with_file(
                        dir.join("dynamic-glibc-plugin.so")
                            .to_str()
                            .unwrap()
                            .to_owned(),
                        beside("dynamic-glibc-plugin.so"),
                    )
            } else if mode.starts_with("dynamic") {
                let beside = |name: &str| std::fs::read(dir.join(name)).unwrap();
                config
                    .with_file(
                        "/lib/ld-musl-x86_64.so.1",
                        std::fs::read("/lib/ld-musl-x86_64.so.1").unwrap(),
                    )
                    .with_file(
                        dir.join("dynamic-plugin.so").to_str().unwrap().to_owned(),
                        beside("dynamic-plugin.so"),
                    )
            } else if mode == "inotify-interpreter"
                || mode == "inotify-exec"
                || mode == "inotify-exec-order"
            {
                // The loader it copies, and beside the program (`/inotify`,
                // as `/proc/self/exe` names it) the one it runs with the copy.
                config
                    .with_file(
                        "/lib/ld-musl-x86_64.so.1",
                        std::fs::read("/lib/ld-musl-x86_64.so.1").unwrap(),
                    )
                    .with_file(
                        "/inotify-interp",
                        std::fs::read(dir.join("inotify-interp")).unwrap(),
                    )
            } else {
                config
            };
            // Their sockets and /proc/sys/net are the first network
            // namespace's, which has none without a policy. This one allows no
            // host.
            let config = if matches!(mode, "buffer-force" | "net-core-files") {
                config.with_network(paludarium::NetworkPolicy::new())
            } else {
                config
            };
            let host = Arc::new(RecordingHost::new());
            if mode == "ignored-start" {
                host.start_ignoring(1 << (2 - 1) | 1 << (3 - 1) | 1 << (13 - 1));
            }
            // Its files must be on a host's file system, as the native run's
            // /tmp is, whose inodes go once nothing uses them (a tmpfs keeps
            // its own): a host directory of its own is the guest's /tmp, as
            // the files tests' is. The mount points of mountpoint-busy-host
            // are a host directory's too, those of mountpoint-busy in memory.
            let mut config = config;
            let host_tmp =
                matches!(mode, "fanotify-drop-caches" | "mountpoint-busy-host").then(|| {
                    let dir = std::env::temp_dir()
                        .join(format!("paludarium-{mode}-{}", std::process::id()));
                    std::fs::create_dir_all(&dir).unwrap();
                    config.mounts.push(paludarium::Mount {
                        host: dir.clone(),
                        guest: b"/tmp".to_vec(),
                    });
                    host.mount_host_directories();
                    dir
                });
            // Their timers and limits wait for CPU time, which the virtual
            // clock does not pass, and the perf cases' clocks count it.
            if matches!(
                mode,
                "cpu-itimer"
                    | "rlimit-cpu"
                    | "cpu-timer"
                    | "cpu-sleep"
                    | "cpu-sleep-others"
                    | "cpu-clock-running"
                    | "cpu-timer-others"
                    | "deadline-moves"
                    | "deadline-moves-later"
                    | "deadline-moves-signal"
                    | "deadline-moves-two"
                    | "deadline-wake"
                    | "waits-other-ends"
                    | "perf-counts"
                    | "perf-exec"
                    | "perf-prctl"
                    | "perf-inherit"
                    | "perf-throttle"
                    | "perf-clock-samples"
                    | "perf-software"
            ) {
                host.measure_cpu_time();
            }
            // It looks at the standard input that the native run has.
            if mode == "poll-standard-streams" {
                host.make_null(paludarium_host::StreamId::Stdin);
            }
            // Their IPv6 connections take a path by a random hash each.
            if matches!(mode, "veth-answers" | "veth-ipv6-source") {
                host.vary_random();
            }
            let session = paludarium_harness::with_test_jit(
                Session::new(config, host.clone()).unwrap(),
                &host,
            )
            .unwrap();
            let start = Instant::now();
            let status = session.run().unwrap();
            let emulated = Outcome {
                stdout: host.stdout(),
                stderr: host.stderr(),
                status,
                elapsed: start.elapsed(),
            };
            if let Some(dir) = host_tmp {
                let _ = std::fs::remove_dir_all(dir);
            }
            println!(
                "{mode}: native {:?} {:?}, emulated {:?} {:?}; stop {:?}",
                native.status,
                native.stdout,
                emulated.status,
                emulated.stdout,
                session.termination_detail()
            );
            if let Err(problem) = ran_its_rows(&native) {
                panic!("{problem}");
            }
            if latest && !on_the_latest_kernel() {
                let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
                let kernel = release.trim();
                match matches_older_kernel(&native, &emulated) {
                    Err(problem) => panic!("on Linux {kernel}: {problem}"),
                    Ok(false) => println!("{test} differs on Linux {kernel}, an older kernel"),
                    // A line of its own, as GitHub reads commands only at the
                    // start of one, and the test's name may be before it.
                    Ok(true) => {
                        let actions = std::env::var_os("GITHUB_ACTIONS").is_some();
                        println!("\n{}", match_notice(test, kernel, actions));
                    }
                }
                return;
            }
            if let Err(error) = compare(&native, &emulated) {
                eprintln!(
                    "{mode}: emulated stderr: {}",
                    String::from_utf8_lossy(&emulated.stderr)
                );
                panic!("{error}");
            }
        });
    }
    /// The rows that change what the whole machine uses, and put it back: only
    /// the latest-kernel virtual machine runs them (ci/latest-kernel/run-suites.sh),
    /// last and alone, with PALUDARIUM_TASK_LIMITS=1. They set
    /// `kernel.threads-max`, below which no one on the machine makes a task, and
    /// the mode, owner, times and extended attributes of the machine's own
    /// `/dev`, `/proc` and `/sys`, such as `/dev/null`, which a case that is stopped would leave changed. A
    /// mount namespace of its own would not help, as the files are the same ones
    /// there, and the emulator makes no device nodes to try in their place.
    mod task_limits {
        #[test]
        #[ignore = "changes the host's /dev and /sys: run only by ci/latest-kernel/run-suites.sh"]
        fn attribute_limits_machine() {
            assert_eq!(
                std::env::var("PALUDARIUM_TASK_LIMITS").as_deref(),
                Ok("1"),
                "changes the host's /dev and /sys: only ci/latest-kernel/run-suites.sh runs it"
            );
            super::case(
                "linux::task_limits::attribute_limits_machine",
                "attribute-limits-machine",
                "attribute-limits",
                &["root"],
            );
        }

        #[test]
        #[ignore = "changes the host's /dev, /proc and /sys: run only by ci/latest-kernel/run-suites.sh"]
        fn attributes_machine() {
            assert_eq!(
                std::env::var("PALUDARIUM_TASK_LIMITS").as_deref(),
                Ok("1"),
                "changes the host's /dev, /proc and /sys: only ci/latest-kernel/run-suites.sh runs it"
            );
            super::case(
                "linux::task_limits::attributes_machine",
                "attributes-machine",
                "attributes",
                &["root"],
            );
        }

        #[test]
        #[ignore = "sets the host's kernel.threads-max: run only by ci/latest-kernel/run-suites.sh"]
        fn nproc_machine() {
            assert_eq!(
                std::env::var("PALUDARIUM_TASK_LIMITS").as_deref(),
                Ok("1"),
                "sets the host's kernel.threads-max: only ci/latest-kernel/run-suites.sh runs it"
            );
            super::case(
                "linux::task_limits::nproc_machine",
                "nproc-machine",
                "nproc",
                &["root"],
            );
        }
    }

    /// One test a case: its name, the guest's mode and the guest. `root` runs
    /// Linux's side as root, through sudo when the tests do not run as root, as
    /// the emulator's guest starts as root; the line above an entry says why
    /// where it needs saying. `latest` marks a case of what only Linux master
    /// has: it must match on the latest kernel (nightly), and on an older one
    /// it runs too, and may match. The line above it says what it is that
    /// only master has, and the guest has no row an older kernel could match:
    /// another difference in it would go unseen there. After `root`, if both.
    /// The entries are sorted by name, one a line, so
    /// that two branches that add cases seldom add them at the same place.
    macro_rules! cases {
        ($($name:ident => ($mode:literal, $binary:literal $(, $mark:ident)*)),* $(,)?) => {$(
            #[test]
            fn $name() {
                case(
                    concat!("linux::", stringify!($name)),
                    $mode,
                    $binary,
                    &[$(stringify!($mark)),*],
                );
            }
        )*};
    }
    cases!(
        // Follows links of `map_files`, and asks as nobody too.
        access_maps => ("access-maps", "access-maps", root),
        // Mounts file systems, and asks as nobody too.
        access_mounts => ("access-mounts", "access-mounts", root),
        // Gives devices addresses in a network namespace of its own.
        address_broadcast_routes => ("address-broadcast-routes", "address-broadcast-routes", root),
        aio_calls => ("aio-calls", "aio"),
        aio_copy_out => ("copy-out-aio", "copy-out-ipc"),
        aio_full => ("aio-full", "aio"),
        aio_getevents => ("aio-getevents", "aio"),
        aio_lifetime => ("aio-lifetime", "aio"),
        aio_mremap => ("aio-mremap", "aio"),
        aio_poll => ("aio-poll", "aio"),
        aio_reap => ("aio-reap", "aio"),
        aio_rw => ("aio-rw", "aio"),
        aio_signalfd => ("aio-signalfd", "aio"),
        aio_streams => ("aio-streams", "aio"),
        aio_timer => ("aio-timer", "aio"),
        alternate_stack => ("alternate-stack", "alternate-stack"),
        // Gives files trusted attributes, and a process a number (CAP_SYS_ADMIN).
        attribute_limits => ("attribute-limits", "attribute-limits", root),
        // Linux 7.0 gives 0, not ENODATA, for a trusted attribute (CAP_SYS_ADMIN) of a
        // process never given any (50704c391fbf).
        attribute_never => ("attribute-never", "attribute-limits", root, latest),
        // Gives files another owner and trusted attributes (CAP_CHOWN, CAP_SYS_ADMIN), and
        // makes network devices in a network namespace of its own (CAP_NET_ADMIN).
        attributes => ("attributes", "attributes", root),
        // Only master's sockets take `user.*` attributes (dc0876b9846d).
        attributes_socket => ("attributes-socket", "attributes", root, latest),
        bad_elf => ("bad-elf", "process"),
        bad_return => ("bad-return", "bad-return"),
        // Mounts binds in a namespace of its own, which needs CAP_SYS_ADMIN.
        behind_binds => ("behind-binds", "behind-binds", root),
        // Mounts in a mount namespace of its own, which needs CAP_SYS_ADMIN.
        bind_gone => ("bind-gone", "bind-gone", root),
        // Mounts in a mount namespace of its own, which needs CAP_SYS_ADMIN.
        bind_source => ("bind-source", "bind-source", root),
        blocked_fault => ("blocked-fault", "blocked-fault"),
        // Its maps need CAP_BPF.
        bpf_batch => ("bpf-batch", "bpf", root),
        // Its maps need CAP_BPF.
        bpf_bloom => ("bpf-bloom", "bpf", root),
        // They need CAP_BPF. Only master takes a header with a layout section,
        // and tells of a wrong log level before a token or a missing capability.
        bpf_btf_header => ("bpf-btf-header", "bpf-btf", root, latest),
        bpf_btf_object => ("bpf-btf-object", "bpf-btf", root),
        // Only master has the kinds LOC_PARAM, LOC_PROTO and LOCSEC.
        bpf_btf_random => ("bpf-btf-random", "bpf-btf", root, latest),
        // Only master has the kinds LOC_PARAM, LOC_PROTO and LOCSEC.
        bpf_btf_types => ("bpf-btf-types", "bpf-btf", root, latest),
        // Its maps need CAP_BPF.
        bpf_calls => ("bpf-calls", "bpf", root),
        // Its maps and loads need CAP_BPF.
        bpf_copy_out => ("bpf-copy-out", "bpf", root),
        // Its maps need CAP_BPF.
        bpf_elements => ("bpf-elements", "bpf", root),
        // Its maps need CAP_BPF.
        bpf_ids => ("bpf-ids", "bpf", root),
        // Its maps need CAP_BPF.
        bpf_lpm => ("bpf-lpm", "bpf", root),
        // Its maps need CAP_BPF.
        bpf_lru => ("bpf-lru", "bpf", root),
        // Its maps need CAP_BPF.
        bpf_maps => ("bpf-maps", "bpf", root),
        // Its maps need CAP_BPF.
        bpf_memory => ("bpf-memory", "bpf", root),
        // Its maps need CAP_BPF.
        bpf_mmap => ("bpf-mmap", "bpf", root),
        // Its maps need CAP_BPF.
        bpf_pin => ("bpf-pin", "bpf", root),
        // Its maps need CAP_BPF.
        bpf_prog_acqrel => ("bpf-prog-acqrel", "bpf-prog", root),
        // It needs CAP_BPF. Master keeps of a register one interval round the
        // circle of its values, where 7.0 keeps an unsigned and a signed one.
        bpf_prog_arcs => ("bpf-prog-arcs", "bpf-prog", root, latest),
        // Its maps need CAP_BPF.
        bpf_prog_array => ("bpf-prog-array", "bpf-prog", root),
        // Its maps need CAP_BPF.
        bpf_prog_atomic => ("bpf-prog-atomic", "bpf-prog", root),
        // Its maps need CAP_BPF.
        bpf_prog_attach => ("bpf-prog-attach", "bpf-prog", root),
        // The programs with a BTF are compared with the kernel that
        // ci/latest-kernel/kernel.json names, whose verifier the emulator
        // has. A later one words some of these logs otherwise: they follow
        // it in the change that brings it into kernel.json.
        //
        // It needs CAP_BPF. Master alone tells in its log what each function
        // took and its name.
        bpf_prog_btf_attributes => ("bpf-prog-btf-attributes", "bpf-prog-btf", root, latest),
        // It needs CAP_BPF. Master alone tells in its log what each function
        // took and its name.
        bpf_prog_btf_functions => ("bpf-prog-btf-functions", "bpf-prog-btf", root, latest),
        // It needs CAP_BPF.
        bpf_prog_btf_information => ("bpf-prog-btf-information", "bpf-prog-btf", root),
        // It needs CAP_BPF. Master alone tells in its log what each function
        // took and its name.
        bpf_prog_btf_lines => ("bpf-prog-btf-lines", "bpf-prog-btf", root, latest),
        // It needs CAP_BPF. Master alone tells in its log what each function
        // took and its name.
        bpf_prog_btf_lines_random => ("bpf-prog-btf-lines-random", "bpf-prog-btf", root, latest),
        // It needs CAP_BPF. Master alone tells in its log what each function
        // took and its name.
        bpf_prog_btf_random => ("bpf-prog-btf-random", "bpf-prog-btf", root, latest),
        // It needs CAP_BPF. Master alone explains a refusal, with the lines of
        // the source, and tells in its log what each function took.
        bpf_prog_btf_sources => ("bpf-prog-btf-sources", "bpf-prog-btf", root, latest),
        // It needs CAP_BPF.
        bpf_prog_btf_tails => ("bpf-prog-btf-tails", "bpf-prog-btf", root),
        // Its maps need CAP_BPF.
        bpf_prog_calls => ("bpf-prog-calls", "bpf-prog", root),
        // Its maps need CAP_BPF.
        bpf_prog_cfg => ("bpf-prog-cfg", "bpf-prog", root),
        // Its maps need CAP_BPF.
        bpf_prog_classic => ("bpf-prog-classic", "bpf-prog", root),
        // Its maps need CAP_BPF.
        bpf_prog_context => ("bpf-prog-context", "bpf-prog", root),
        // Its map needs CAP_BPF. Master takes the context for a helper's memory
        // of a BPF_PROG_TYPE_SYSCALL program (ae5ef001aa), and so lists it in
        // the types a memory argument may have; and it keeps the context's
        // offsets in one (022ac0750883), which it checks in another order.
        bpf_prog_context_memory => ("bpf-prog-context-memory", "bpf-prog", root, latest),
        // It needs CAP_BPF. Master alone counts no copy nothing reads any
        // more among those a jump tells.
        bpf_prog_copies => ("bpf-prog-copies", "bpf-prog", root, latest),
        // Its maps need CAP_BPF.
        bpf_prog_corpus => ("bpf-prog-corpus", "bpf-prog", root),
        // Its maps need CAP_BPF.
        bpf_prog_excl => ("bpf-prog-excl", "bpf-prog", root),
        // It needs CAP_BPF. Master explains a refusal after its line
        // (5ad746166341), which 7.0 does not.
        bpf_prog_explained => ("bpf-prog-explained", "bpf-prog", root, latest),
        // Its map needs CAP_BPF. Master says first what may not be in a function
        // (c26e97721b17), and asks of a pointer moved far that its whole offset
        // be near (022ac0750883).
        bpf_prog_far => ("bpf-prog-far", "bpf-prog", root, latest),
        // It needs CAP_BPF. It reads master's explanation of a refusal
        // (5ad746166341), which lists the jumps written as plain ones before
        // the walk.
        bpf_prog_known_jumps => ("bpf-prog-known-jumps", "bpf-prog", root, latest),
        // Its maps need CAP_BPF.
        bpf_prog_ldabs => ("bpf-prog-ldabs", "bpf-prog", root),
        // It needs CAP_BPF. It compares the end of the log's trace.
        bpf_prog_limit => ("bpf-prog-limit", "bpf-prog", root, latest),
        // Its maps need CAP_BPF.
        bpf_prog_load => ("bpf-prog-load", "bpf", root),
        // It needs CAP_BPF. It reads master's explanation of a refusal
        // (5ad746166341).
        bpf_prog_long_paths => ("bpf-prog-long-paths", "bpf-prog", root, latest),
        // The same.
        bpf_prog_long_paths_before => ("bpf-prog-long-paths-before", "bpf-prog", root, latest),
        // The same.
        bpf_prog_long_paths_branches => ("bpf-prog-long-paths-branches", "bpf-prog", root, latest),
        // Its maps need CAP_BPF.
        bpf_prog_map_hash => ("bpf-prog-map-hash", "bpf-prog", root),
        // Its maps need CAP_BPF.
        bpf_prog_maps => ("bpf-prog-maps", "bpf-prog", root),
        // Its map needs CAP_BPF. Master learns whether a lookup is null
        // from a register known to be 0 (2f4cb53eed44) and not from the
        // stack's pointer (d3ef6c097ba0); 7.0 the other way.
        bpf_prog_null_checks => ("bpf-prog-null-checks", "bpf-prog", root, latest),
        // Its programs need CAP_BPF, and its mount CAP_SYS_ADMIN.
        bpf_prog_pin => ("bpf-prog-pin", "bpf-prog", root),
        // Its maps need CAP_BPF.
        bpf_prog_ranges => ("bpf-prog-ranges", "bpf-prog", root),
        // It needs CAP_BPF. It compares the log's trace and explanations.
        bpf_prog_references => ("bpf-prog-references", "bpf-prog", root, latest),
        // Its maps need CAP_BPF.
        bpf_prog_rewrites => ("bpf-prog-rewrites", "bpf-prog", root),
        // Its maps need CAP_BPF.
        bpf_prog_segments => ("bpf-prog-segments", "bpf-prog", root),
        // It needs CAP_BPF. Master writes a line of the log's statistics
        // for each function (c2e6c7de8830), which 7.0 does not.
        bpf_prog_statistics => ("bpf-prog-statistics", "bpf-prog", root, latest),
        // It needs CAP_BPF. Master knows the step a number's values are
        // apart, which 7.0 does not.
        bpf_prog_steps => ("bpf-prog-steps", "bpf-prog", root, latest),
        // Its maps need CAP_BPF.
        bpf_prog_tail_call => ("bpf-prog-tail-call", "bpf-prog", root),
        // Its maps need CAP_BPF.
        bpf_prog_tcp => ("bpf-prog-tcp", "bpf-prog", root),
        // Its maps need CAP_BPF.
        bpf_prog_testrun => ("bpf-prog-testrun", "bpf-prog", root),
        // Its maps need CAP_BPF. It compares the log's trace, which is written
        // as master writes it.
        bpf_prog_trace => ("bpf-prog-trace", "bpf-prog", root, latest),
        // Its maps need CAP_BPF.
        bpf_prog_udp => ("bpf-prog-udp", "bpf-prog", root),
        // Its maps need CAP_BPF. Master keeps a value's pointer's fixed and
        // variable offsets in one (022ac0750883), which 7.0 keeps apart.
        bpf_prog_value_offsets => ("bpf-prog-value-offsets", "bpf-prog", root, latest),
        // Its maps need CAP_BPF.
        bpf_prog_verify => ("bpf-prog-verify", "bpf-prog", root),
        // It needs CAP_BPF. Master knows a read of the stack is 0 where its
        // bytes are of a spill of 0 (69fdbe63e169), which 7.0 does not.
        bpf_prog_zero_spills => ("bpf-prog-zero-spills", "bpf-prog", root, latest),
        // Its maps need CAP_BPF.
        bpf_queue => ("bpf-queue", "bpf", root),
        // SO_SNDBUFFORCE and SO_RCVBUFFORCE (CAP_NET_ADMIN), then as another user.
        buffer_force => ("buffer-force", "buffer-force", root),
        // It makes a network namespace.
        buffer_most => ("buffer-most", "buffer-most", root),
        // Opens and changes files as root and as other users.
        by_proc_links => ("by-proc-links", "by-proc-links", root),
        by_proc_links_dots => ("by-proc-links-dots", "by-proc-links", root),
        by_proc_links_dots_by => ("by-proc-links-dots-by", "by-proc-links", root),
        by_proc_links_dots_more => ("by-proc-links-dots-more", "by-proc-links", root),
        by_proc_links_shm => ("by-proc-links-shm", "by-proc-links", root),
        // Limits the namespaces and tasks of a user, which needs root.
        clone_base_order => ("clone-base-order", "clone-base-order", root),
        clone_flags => ("clone-flags", "clone-flags"),
        clone_high_bits => ("clone-high-bits", "process"),
        clone_parent => ("clone-parent", "clone-parent"),
        clone_sighand => ("clone-sighand", "process"),
        clone_vm => ("clone-vm", "process"),
        command_missing => ("missing", "command"),
        command_output => ("output", "command"),
        command_pre_exec => ("pre-exec", "command"),
        command_pre_exec_missing => ("pre-exec-missing", "command"),
        command_spawn => ("spawn", "command"),
        command_status => ("status", "command"),
        // Its rows take a network namespace of their own.
        copy_out_datagram_size => ("copy-out-datagram-size", "copy-out", root),
        copy_out_file_read => ("copy-out-file-read", "copy-out"),
        copy_out_getdents => ("copy-out-getdents", "copy-out"),
        copy_out_getrandom => ("copy-out-getrandom", "copy-out"),
        copy_out_getsockopt => ("copy-out-getsockopt", "copy-out"),
        // setgroups needs root, and capget shows root's sets.
        copy_out_ids => ("copy-out-ids", "copy-out", root),
        // Its rows take a network namespace of their own.
        copy_out_inet => ("copy-out-inet", "copy-out", root),
        copy_out_inet_read => ("copy-out-inet-read", "copy-out", root),
        copy_out_io_uring => ("copy-out-io-uring", "copy-out-ipc"),
        copy_out_lsm => ("copy-out-lsm", "copy-out-security"),
        copy_out_msg => ("copy-out-msg", "copy-out-ipc"),
        copy_out_read => ("copy-out-read", "copy-out"),
        copy_out_readlink => ("copy-out-readlink", "copy-out"),
        copy_out_recv => ("copy-out-recv", "copy-out"),
        copy_out_recvmmsg => ("copy-out-recvmmsg", "copy-out"),
        copy_out_recvmsg => ("copy-out-recvmsg", "copy-out"),
        copy_out_seccomp => ("copy-out-seccomp", "copy-out-security"),
        copy_out_sem => ("copy-out-sem", "copy-out-ipc"),
        copy_out_shm => ("copy-out-shm", "copy-out-ipc"),
        copy_out_socket_read => ("copy-out-socket-read", "copy-out"),
        copy_out_socket_send => ("copy-out-socket-send", "copy-out"),
        // Its AF_INET rows take a network namespace of their own.
        copy_out_socketpair => ("copy-out-socketpair", "copy-out", root),
        copy_out_stream_parts => ("copy-out-stream-parts", "copy-out"),
        copy_out_structs => ("copy-out-structs", "copy-out"),
        copy_out_sys => ("copy-out-sys", "copy-out"),
        copy_out_taken => ("copy-out-taken", "copy-out"),
        copy_out_taken_vector => ("copy-out-taken-vector", "copy-out"),
        copy_out_tty => ("copy-out-tty", "copy-out"),
        copy_out_userfaultfd => ("copy-out-userfaultfd", "copy-out-security"),
        copy_out_write => ("copy-out-write", "copy-out-ipc"),
        // Makes a UTS namespace of its own (CAP_SYS_ADMIN).
        copy_range_counts => ("copy-range-counts", "copy-range-counts", root),
        copy_range_end => ("copy-range-end", "copy-range-end"),
        // `Mems_allowed` is as wide as the machine's nodes only in master
        // (c4f392a35c4f), so this one does not print how wide it is.
        cpus_allowed => ("cpus-allowed", "cpus-allowed"),
        // That width, new in master (c4f392a35c4f).
        cpus_allowed_memory_nodes => ("memory-nodes", "cpus-allowed", latest),
        // Makes deadline tasks.
        deadline_moves => ("deadline-moves", "deadline-moves", root),
        // Makes deadline tasks.
        deadline_moves_later => ("deadline-moves-later", "deadline-moves", root),
        // Makes deadline tasks.
        deadline_moves_signal => ("deadline-moves-signal", "deadline-moves", root),
        // Makes deadline tasks.
        deadline_moves_two => ("deadline-moves-two", "deadline-moves", root),
        descriptor_table_size => ("descriptor-table-size", "descriptor-table-size"),
        // Mounts in a mount namespace of its own, which takes CAP_SYS_ADMIN.
        dev_mounts => ("dev-mounts", "dev-mounts", root),
        // Changes devices' MTUs in network namespaces of its own.
        device_mtu => ("device-mtu", "device-mtu", root),
        // Changes devices' MTUs in network namespaces of its own.
        device_mtu6 => ("device-mtu6", "device-mtu6", root),
        // Mounts devpts file systems in a mount namespace of its own.
        devpts_instances => ("devpts-instances", "devpts-instances", root),
        // Mounts in a user namespace of its own, whose maps take root's number.
        dir_in_tree => ("dir-in-tree", "dir-in-tree", root),
        // Mounts a tmpfs and a devtmpfs in a namespace it makes, and makes and
        // removes names of its own in /dev.
        directory_sizes => ("directory-sizes", "directory-sizes", root),
        dnotify_calls => ("dnotify-calls", "inotify"),
        dnotify_events => ("dnotify-events", "inotify"),
        // Writes fs.dir-notify-enable.
        dnotify_switch => ("dnotify-switch", "inotify", root),
        double_reap => ("double-reap", "process"),
        // Changes its IDs in processes it makes.
        dumpable_shared_memory => ("dumpable-shared-memory", "dumpable-shared-memory", root),
        // Only master keeps the files of a process that has ended its user's
        // (6b1c66c9; root's in 7.0), so only there do they follow what those
        // still in its memory set. The middle row of the three (root's, once
        // the other set 0) reads the same on 7.0: it is the step between.
        dumpable_shared_memory_ended => ("dumpable-shared-memory-ended", "dumpable-shared-memory", root, latest),
        // Only master has unshare's UNSHARE_EMPTY_MNTNS and clone3's
        // CLONE_EMPTY_MNTNS (9d4e752a24f7), which need CAP_SYS_ADMIN.
        empty_mntns => ("empty-mntns", "empty-mntns", root, latest),
        epoll_ctl_order => ("epoll-ctl-order", "epoll-ctl-order"),
        epoll_tell_calls => ("epoll-tell-calls", "epoll-tell", root),
        epoll_tell_datagrams => ("epoll-tell-datagrams", "epoll-tell", root),
        epoll_tell_neighbours => ("epoll-tell-neighbours", "epoll-tell", root),
        epoll_tell_orders => ("epoll-tell-orders", "epoll-tell", root),
        epoll_tell_sends => ("epoll-tell-sends", "epoll-tell", root),
        epoll_tell_settings => ("epoll-tell-settings", "epoll-tell", root),
        epoll_tell_signals => ("epoll-tell-signals", "epoll-tell", root),
        epoll_tell_sleeping => ("epoll-tell-sleeping", "epoll-tell", root),
        epoll_tell_terminals => ("epoll-tell-terminals", "epoll-tell", root),
        eventfd_writes => ("eventfd-writes", "eventfd-writes"),
        // Mounts, confines itself and marks files for fanotify.
        exec_check => ("exec-check", "exec-check", root),
        exec_fault => ("exec-fault", "process"),
        // Marks files for fanotify's permission events.
        exec_lease_order => ("exec-lease-order", "exec-lease-order", root),
        exec_strings => ("exec-strings", "exec-strings"),
        exec_thread => ("exec-thread", "process"),
        exit_signal => ("exit-signal", "wait-clone"),
        // Only master has FD_FAILFS_ROOT (cdf930a00949); one child runs as
        // nobody.
        failfs_cwd => ("failfs-cwd", "failfs-cwd", root, latest),
        // Only master has FD_FAILFS_ROOT (cdf930a00949); one child runs as
        // nobody.
        failfs_root => ("failfs-root", "failfs-root", root, latest),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_access_perm => ("fanotify-access-perm", "fanotify", root),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_aio_perm => ("fanotify-aio-perm", "fanotify", root),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_drop_caches => ("fanotify-drop-caches", "fanotify", root),
        // Marks files for fanotify and mounts a tmpfs (CAP_SYS_ADMIN).
        fanotify_empty => ("fanotify-empty", "fanotify-empty", root),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_events => ("fanotify-events", "fanotify", root),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_exec_perm => ("fanotify-exec-perm", "fanotify", root),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_fid => ("fanotify-fid", "fanotify", root),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_fifo_names => ("fanotify-fifo-names", "fanotify", root),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_init => ("fanotify-init", "fanotify", root),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_marks => ("fanotify-marks", "fanotify", root),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_merge_window => ("fanotify-merge-window", "fanotify", root),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_mount_events => ("fanotify-mount-events", "fanotify", root),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_mount_moves => ("fanotify-mount-moves", "fanotify", root),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_mounts => ("fanotify-mounts", "fanotify", root),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_open_exec => ("fanotify-open-exec", "fanotify", root),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_perm => ("fanotify-perm", "fanotify", root),
        // unshare(CLONE_NEWPID), groups and marks need CAP_SYS_ADMIN.
        fanotify_pid_namespace => ("fanotify-pid-namespace", "fanotify", root),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_pidfd => ("fanotify-pidfd", "fanotify", root),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_pidfd_info => ("fanotify-pidfd-info", "fanotify", root),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_superblock_marks => ("fanotify-superblock-marks", "fanotify", root),
        // Its groups and marks need CAP_SYS_ADMIN.
        fanotify_unprivileged => ("fanotify-unprivileged", "fanotify", root),
        // Only master has fchroot (20370a5f5d9b), which needs
        // CAP_SYS_CHROOT; one child refuses it as nobody.
        fchroot => ("fchroot", "fchroot", root, latest),
        // An ended task's files are root's.
        fdinfo_reads => ("fdinfo-reads", "fdinfo-reads", root),
        // Gives a new process the number of one that ended.
        fdinfo_table => ("fdinfo-table", "fdinfo-table", root),
        fetch_refused => ("fetch-refused", "fetch-refused"),
        fifo_links => ("fifo-links", "fifo-links"),
        // Makes a network namespace for its internet and netlink sockets.
        flock_any_file => ("flock-any-file", "flock-any-file", root),
        forced_signal_traced => ("forced-signal-traced", "forced-signal-traced"),
        // Makes a network namespace, and its checks depend on CAP_NET_ADMIN.
        freebind => ("freebind", "freebind", root),
        fsize_signal => ("fsize-signal", "fsize-signal"),
        // Mounts in a mount namespace of its own, which needs CAP_SYS_ADMIN.
        // Only master has fsmount's FSMOUNT_NAMESPACE (0209e31659d6).
        fsmount_namespace => ("fsmount-namespace", "fsmount-namespace", root, latest),
        // Mounts in a mount namespace of its own, which needs CAP_SYS_ADMIN.
        fspick_gone => ("fspick-gone", "fspick-gone", root),
        // Takes an address from the loopback of a network namespace of its own.
        gone_source_address => ("gone-source-address", "gone-source-address", root),
        handler_rax => ("handler-rax", "handler-rax"),
        handler_registers => ("handler-registers", "handler-registers"),
        // Mounts in namespaces of its own, whose map of root needs root.
        held_in_tree => ("held-in-tree", "held-in-tree", root),
        hw_probe_fxrstor => ("hw-probe-fxrstor", "single-step"),
        hw_probe_fxsave => ("hw-probe-fxsave", "single-step"),
        hw_probe_maskmovdqu => ("hw-probe-maskmovdqu", "single-step"),
        hw_probe_x87 => ("hw-probe-x87", "single-step"),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        inet_address => ("inet-address", "inet-address", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        inet_diag_device => ("inet-diag-device", "inet-diag-device", root),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        inet_lowat => ("inet-lowat", "inet-lowat", root),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        inet_peek_off => ("inet-peek-off", "inet-peek-off", root),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        inet_peek_waitall => ("inet-peek-waitall", "inet-peek-waitall", root),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        inet_read_waitall => ("inet-read-waitall", "inet-peek-waitall", root),
        inotify_calls => ("inotify-calls", "inotify"),
        inotify_close_order => ("inotify-close-order", "inotify"),
        inotify_content => ("inotify-content", "inotify"),
        inotify_directory => ("inotify-directory", "inotify"),
        inotify_exec => ("inotify-exec", "inotify"),
        inotify_exec_order => ("inotify-exec-order", "inotify"),
        inotify_fifo => ("inotify-fifo", "inotify"),
        inotify_fifo_moved => ("inotify-fifo-moved", "inotify"),
        inotify_files => ("inotify-files", "inotify"),
        inotify_flags => ("inotify-flags", "inotify"),
        inotify_handles => ("inotify-handles", "inotify"),
        inotify_held => ("inotify-held", "inotify"),
        inotify_home => ("inotify-home", "inotify"),
        inotify_instance => ("inotify-instance", "inotify"),
        inotify_interpreter => ("inotify-interpreter", "inotify"),
        inotify_moved => ("inotify-moved", "inotify"),
        inotify_open_handles => ("inotify-open-handles", "inotify"),
        inotify_overflow => ("inotify-overflow", "inotify"),
        inotify_read => ("inotify-read", "inotify"),
        inotify_running => ("inotify-running", "inotify"),
        // Mounts a tmpfs in a mount namespace of its own.
        inotify_unmount => ("inotify-unmount", "inotify", root),
        inotify_unnamed_handles => ("inotify-unnamed-handles", "inotify"),
        inotify_wait => ("inotify-wait", "inotify"),
        int3 => ("int3", "single-step"),
        // Makes a network namespace and a pair of devices in it
        // (CAP_SYS_ADMIN, CAP_NET_ADMIN), then asks as a user.
        interface_addresses => ("interface-addresses", "interface-addresses", root),
        // Makes a network namespace and a pair of devices in it
        // (CAP_SYS_ADMIN, CAP_NET_ADMIN), then asks as a user.
        interface_addresses6 => ("interface-addresses6", "interface-addresses6", root),
        // Makes a network namespace and a pair of devices in it
        // (CAP_SYS_ADMIN, CAP_NET_ADMIN), then asks as a user.
        interface_requests => ("interface-requests", "interface-requests", root),
        invalid_clone => ("invalid-clone", "process"),
        invalid_wait => ("invalid-wait", "process"),
        // Writes net.ipv6.auto_flowlabels in a network namespace of its
        // own (so as root).
        ip_autoflowlabel => ("ip-autoflowlabel", "ip-options", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        ip_cmsg => ("ip-cmsg", "ip-options", root),
        // Makes a network namespace, an address and a route in it (so as
        // root).
        ip_dontroute => ("ip-dontroute", "ip-options", root),
        // Makes a network namespace (so as root), and its last rows run as
        // nobody, without CAP_NET_RAW or CAP_NET_ADMIN.
        ip_mark => ("ip-mark", "ip-options", root),
        // Connects on the loopback of a network namespace of its own (so as
        // root).
        ip_minttl => ("ip-minttl", "ip-minttl", root),
        // Makes network namespaces, and changes devices and routes there.
        ip_mtu => ("ip-mtu", "ip-mtu", root),
        // Makes network namespaces, and changes devices and routes there.
        ip_mtu6 => ("ip-mtu6", "ip-mtu6", root),
        // Makes a network namespace (so as root), and its last rows run as
        // nobody, without CAP_NET_RAW or CAP_NET_ADMIN.
        ip_option_checks => ("ip-option-checks", "ip-options", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        ip_options => ("ip-options", "ip-options", root),
        // Connects on the loopback of a network namespace of its own (so as
        // root), and its last rows run as nobody, without CAP_NET_ADMIN.
        ip_options_kept => ("ip-options-kept", "ip-options", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        ip_pktinfo => ("ip-pktinfo", "ip-options", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        ip_recverr => ("ip-recverr", "ip-options", root),
        // Makes a network namespace (so as root), whose lo and ICMP credits
        // it has alone, as ip_recverr does; no row needs privilege else.
        ip_recverr_cmsgs => ("ip-recverr-cmsgs", "ip-options", root),
        // Makes a network namespace (so as root), whose ICMP credits it has
        // alone.
        ip_recverr_rcvbuf => ("ip-recverr-rcvbuf", "ip-options", root),
        // Makes a network namespace (so as root) for its connections.
        ip_tclass => ("ip-tclass", "ip-options", root),
        ip_ttl => ("ip-ttl", "ip-options", root),
        // Raises the limits of an IPC namespace it makes.
        ipc_large => ("ipc-large", "ipc-large", root),
        // Mounts in a mount namespace of its own, as root.
        kept_mount_flags => ("kept-mount-flags", "kept-mount-flags", root),
        // Opens files of /proc and /sys to write that only root may.
        kernel_files => ("kernel-files", "kernel-files", root),
        // Remounts /proc in a mount namespace (so as root), and opens the
        // files as a user too.
        kernel_opens => ("kernel-opens", "kernel-opens", root),
        // Sets up keyrings as root and becomes other users.
        keys_calls => ("keys-calls", "keys", root),
        // Makes keys as root, as the other keys cases do.
        keys_copy_out => ("keys-copy-out", "keys", root),
        // Sets up keyrings as root and becomes other users.
        keys_keyrings => ("keys-keyrings", "keys", root),
        // Sets up keyrings as root and becomes other users.
        keys_parent => ("keys-parent", "keys", root),
        // Sets up keyrings as root and becomes other users.
        keys_permissions => ("keys-permissions", "keys", root),
        // Makes keys as root and reads /proc/keys as nobody too.
        keys_proc => ("keys-proc", "keys", root),
        // Makes keys as root, as the other keys cases do.
        keys_proc_files => ("keys-proc-files", "keys", root),
        // Makes keys as root, as the other keys cases do.
        keys_proc_holders => ("keys-proc-holders", "keys", root),
        // Restricts itself without no_new_privs, which needs CAP_SYS_ADMIN.
        keys_proc_landlock => ("keys-proc-landlock", "keys", root),
        // Makes keys as root, as the other keys cases do.
        keys_proc_memory => ("keys-proc-memory", "keys", root),
        // Only Linux master lets go of /dev/zero's file under a private mapping; makes keys as root.
        keys_proc_memory_latest => ("keys-proc-memory-latest", "keys", root, latest),
        // Makes keys as root, as the other keys cases do.
        keys_proc_threads => ("keys-proc-threads", "keys", root),
        // Maps uid 0 into the user namespaces it joins and makes.
        keys_proc_userns => ("keys-proc-userns", "keys", root),
        // Writes root's key sysctls and becomes a user of its own.
        keys_sysctl => ("keys-sysctl", "keys", root),
        // Sets up keyrings as root and becomes other users.
        keys_threads => ("keys-threads", "keys", root),
        last_fault => ("last-fault", "last-fault"),
        // Marks files for fanotify, which takes CAP_SYS_ADMIN.
        lease_opens => ("lease-opens", "lease-opens", root),
        // Mounts in a mount namespace of its own (CAP_SYS_ADMIN).
        link_asks_mount => ("link-asks-mount", "link-asks-mount", root),
        // Linux master's RTM_GETMULTICAST dump of AF_PACKET (ebff14be20c3); makes a
        // network namespace with a veth pair (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        link_groups => ("link-groups", "link-groups", root, latest),
        // Mounts file systems in a mount namespace of its own (CAP_SYS_ADMIN).
        link_mounts => ("link-mounts", "link-mounts", root),
        // Remounts with the mounts its own (CAP_SYS_ADMIN).
        links_into_kernel => ("links-into-kernel", "links-into-kernel", root),
        // Looks at processes of root and of a user, as both.
        links_not_followed => ("links-not-followed", "links-not-followed", root),
        // Makes mounts and another root, which need CAP_SYS_ADMIN.
        links_to_make => ("links-to-make", "links-to-make", root),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        // Only master keeps a TCP socket that listened from connecting later,
        // and one that connected from listening.
        listen_connect_tcp => ("listen-connect-tcp", "listen-connect", root, latest),
        // Makes a network namespace (CAP_SYS_ADMIN).
        listen_connect_unix => ("listen-connect-unix", "listen-connect", root),
        // Asks of every namespace, and mounts.
        listns_held => ("listns-held", "listns-held", root),
        // Mounts a tmpfs (CAP_SYS_ADMIN).
        long_links => ("long-links", "long-links", root),
        // Of files that take CAP_SYS_ADMIN too, such as a BPF map.
        lseek_whence => ("lseek-whence", "lseek-whence", root),
        // Opens files that no one may write for writing (CAP_DAC_OVERRIDE).
        made_events => ("made-events", "made-events", root),
        // Mounts in a mount namespace of its own, which needs CAP_SYS_ADMIN.
        made_events_more => ("made-events-more", "made-events-more", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        mapped_source => ("mapped-source", "mapped-source", root),
        // Makes a network namespace.
        mapped_to_ipv6 => ("mapped-to-ipv6", "mapped-to-ipv6", root),
        // Makes a network namespace (CAP_SYS_ADMIN).
        mctp_full_buffer => ("mctp-full-buffer", "mctp-full-buffer", root),
        // Linux master sends from an MCTP interface with no address (8af20defc4ed);
        // makes a network namespace (CAP_SYS_ADMIN).
        mctp_no_address => ("mctp-no-address", "mctp-no-address", root, latest),
        // Mounts a tmpfs in a mount namespace of its own, which needs CAP_SYS_ADMIN.
        modification_times => ("modification-times", "modification-times", root),
        // Mounts in a mount namespace of its own, which needs CAP_SYS_ADMIN.
        mount_in_use => ("mount-in-use", "mount-in-use", root),
        // Mounts in a mount namespace of its own, which needs CAP_SYS_ADMIN.
        mount_poll => ("mount-poll", "mount-poll", root),
        // Mounts as mount-poll does. Master tells a poll of the mounts of a
        // propagation type or a peer group given by mount(2) or move_mount(2)
        // (0ae44a20835e), and so do only some of the runners' kernels
        // (7.0.0-1021-aws, not 7.0.0-1018-aws).
        mount_poll_types => ("mount-poll-types", "mount-poll", root, latest),
        // Mounts in mount namespaces of its own, which needs CAP_SYS_ADMIN.
        mountpoint_busy => ("mountpoint-busy", "mountpoint-busy", root),
        // Its mounts need CAP_SYS_ADMIN. Master takes a mount off the one it is
        // on when the directory of that one is removed, where the
        // runners' 7.0 (7.0.0-1024-azure) leaves it.
        mountpoint_busy_below => ("mountpoint-busy-below", "mountpoint-busy", root, latest),
        // The same as mountpoint_busy, on files of a host directory.
        mountpoint_busy_host => ("mountpoint-busy-host", "mountpoint-busy", root),
        // Makes IPC and network namespaces of its own, for the namespace's default limits, and
        // becomes an unprivileged user.
        mqueue_accounts => ("mqueue-accounts", "mqueue", root),
        // Makes IPC and network namespaces of its own, for the namespace's default limits, and
        // becomes an unprivileged user.
        mqueue_calls => ("mqueue-calls", "mqueue", root),
        // Makes IPC and network namespaces of its own, for the namespace's default limits, and
        // becomes an unprivileged user.
        mqueue_congested => ("mqueue-congested", "mqueue", root),
        mqueue_copy_out => ("copy-out-mqueue", "copy-out-ipc"),
        // Makes IPC and network namespaces of its own, for the namespace's default limits, and
        // becomes an unprivileged user.
        mqueue_dev => ("mqueue-dev", "mqueue", root),
        // Makes IPC and network namespaces of its own, for the namespace's default limits, and
        // becomes an unprivileged user.
        mqueue_files => ("mqueue-files", "mqueue", root),
        // Makes IPC and network namespaces of its own, for the namespace's default limits, and
        // becomes an unprivileged user.
        mqueue_fork => ("mqueue-fork", "mqueue", root),
        // Makes IPC and network namespaces of its own, for the namespace's default limits, and
        // becomes an unprivileged user.
        mqueue_limits => ("mqueue-limits", "mqueue", root),
        // Makes IPC and network namespaces of its own, for the namespace's default limits, and
        // becomes an unprivileged user.
        mqueue_links => ("mqueue-links", "mqueue", root),
        // Makes IPC and network namespaces of its own, for the namespace's default limits, and
        // becomes an unprivileged user.
        mqueue_notify => ("mqueue-notify", "mqueue", root),
        // Makes IPC and network namespaces of its own, for the namespace's default limits, and
        // becomes an unprivileged user.
        mqueue_poll => ("mqueue-poll", "mqueue", root),
        // Makes IPC and network namespaces of its own, for the namespace's default limits, and
        // becomes an unprivileged user.
        mqueue_room => ("mqueue-room", "mqueue", root),
        // Makes IPC and network namespaces of its own.
        mqueue_shared_files => ("mqueue-shared-files", "mqueue", root),
        // Makes IPC and network namespaces of its own, for the namespace's default limits, and
        // becomes an unprivileged user.
        mqueue_sysctl => ("mqueue-sysctl", "mqueue", root),
        // Makes IPC and network namespaces of its own, for the namespace's default limits, and
        // becomes an unprivileged user.
        mqueue_wait => ("mqueue-wait", "mqueue", root),
        mremap_several => ("mremap-several", "mremap-several"),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        multicast_groups => ("multicast-groups", "multicast-groups", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        multicast_groups6 => ("multicast-groups6", "multicast-groups6", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        multicast_sources => ("multicast-sources", "multicast-sources", root),
        // Closes a directory to another user and asks as that user.
        names_behind => ("names-behind", "names-behind", root),
        // Makes names in /dev and asks as another user, which root does.
        names_not_there => ("names-not-there", "names-not-there", root),
        // Mounts a BPF file system and pins a map, which need CAP_SYS_ADMIN.
        names_there => ("names-there", "names-there", root),
        // Makes namespaces and mounts, which need CAP_SYS_ADMIN.
        namespace_files => ("namespace-files", "namespace-files", root),
        // Makes user namespaces, which Ubuntu leaves without capabilities for
        // a user that is not root.
        namespace_limits => ("namespace-limits", "namespace-limits", root),
        // Writes net.core's files, with the values they have or bad ones, and
        // makes a network namespace (CAP_NET_ADMIN, CAP_SYS_ADMIN).
        net_core_files => ("net-core-files", "net-core-files", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        net_dev_counters => ("net-dev-counters", "net-dev-counters", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        net_dev_dropped => ("net-dev-dropped", "net-dev-dropped", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        net_dev_ndisc => ("net-dev-ndisc", "net-dev-ndisc", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        net_dev_syn_lost => ("net-dev-syn-lost", "net-dev-tcp", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        net_dev_tcp => ("net-dev-tcp", "net-dev-tcp", root),
        // Makes a network namespace, which needs CAP_SYS_ADMIN.
        netlink_dump_full => ("netlink-dump-full", "netlink-dump-full", root),
        // Linux master sends a part of a dump whenever the receive buffer is
        // not full, where the CI runners' older kernel gives ENOBUFS for one
        // that does not fit beside what the buffer holds. As root, as the case above.
        netlink_dump_full_latest => ("netlink-dump-full-latest", "netlink-dump-full", root, latest),
        // The older kernel sends no part beside the reservations, as above.
        netlink_dump_held_latest => ("netlink-dump-held-latest", "netlink-dump-full", root, latest),
        // Makes network namespaces, which needs CAP_SYS_ADMIN.
        netlink_full => ("netlink-full", "netlink-full", root),
        // Makes network namespaces, and its checks depend on CAP_NET_ADMIN.
        netlink_groups => ("netlink-groups", "netlink-groups", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        netlink_link_netns => ("netlink-link-netns", "netlink-options", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        netlink_listen_all_nsid => ("netlink-listen-all-nsid", "netlink-options", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        netlink_no_enobufs => ("netlink-no-enobufs", "netlink-options", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        netlink_nsid => ("netlink-nsid", "netlink-options", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        netlink_nsid_gone => ("netlink-nsid-gone", "netlink-options", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        netlink_nsid_write => ("netlink-nsid-write", "netlink-options", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        netlink_option_flags => ("netlink-option-flags", "netlink-options", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        netlink_pktinfo => ("netlink-pktinfo", "netlink-options", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        netlink_target_netnsid => ("netlink-target-netnsid", "netlink-options", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        netlink_write_credentials => ("netlink-write-credentials", "netlink-options", root),
        no_child => ("no-child", "process"),
        no_new_privs => ("no-new-privs", "no-new-privs"),
        // Makes user namespaces, as namespace_limits.
        notify_limits => ("notify-limits", "notify-limits", root),
        // Becomes users of its own, whose tasks it counts.
        nproc_exec => ("nproc-exec", "nproc", root),
        // Becomes users of its own and makes user namespaces.
        nproc_namespace => ("nproc-namespace", "nproc", root),
        // Becomes users of its own, whose tasks it counts.
        nproc_tasks => ("nproc-tasks", "nproc", root),
        null_position => ("null-position", "null-position"),
        // Only master has O_EMPTYPATH; makes a root and binds /proc into it.
        open_emptypath_chroot => ("open-emptypath-chroot", "open-emptypath-chroot", root, latest),
        // Only master has O_EMPTYPATH, for openat, openat2 and io_uring's opens.
        open_emptypath_latest => ("open-emptypath", "open-emptypath-latest", latest),
        // Mounts, and becomes a user of its own.
        open_mode_3 => ("open-mode-3", "open-mode-3", root),
        // A ".." out of a bind mount of a directory that the kernel makes. Mounts
        // in a mount namespace of its own.
        openat2_up => ("openat2-up", "openat2-up", root),
        own_lock_query => ("own-lock-query", "own-lock-query"),
        // Mounts in mount namespaces of its own, which needs CAP_SYS_ADMIN.
        own_mount => ("own-mount", "own-mount", root),
        own_mount_calls => ("own-mount-calls", "own-mount-calls", root),
        // Makes two network namespaces and pairs of devices between them
        // (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        packet_info_source => ("packet-info-source", "packet-info-source", root),
        packet_info_source6 => ("packet-info-source6", "packet-info-source6", root),
        // What a process that exited still has pending is Linux master's; the CI
        // runner's kernel was not asked.
        pending_table_ends => ("pending-table-ends", "pending-table", latest),
        // When a pending signal goes is Linux master's, as above.
        pending_table_runs_blocks_process => ("pending-table-runs-blocks-process", "pending-table", latest),
        // When a pending signal goes is Linux master's, as above.
        pending_table_runs_blocks_thread => ("pending-table-runs-blocks-thread", "pending-table", latest),
        // When a pending signal goes is Linux master's, as above.
        pending_table_runs_open => ("pending-table-runs-open", "pending-table", latest),
        // When a pending signal goes is Linux master's, as above.
        pending_table_sleeps_blocks => ("pending-table-sleeps-blocks", "pending-table", latest),
        // When a pending signal goes is Linux master's, as above.
        pending_table_sleeps_open => ("pending-table-sleeps-open", "pending-table", latest),
        // When a pending signal goes is Linux master's, as above.
        pending_table_traced_blocks => ("pending-table-traced-blocks", "pending-table", latest),
        // When a pending signal goes is Linux master's, as above.
        pending_table_traced_open => ("pending-table-traced-open", "pending-table", latest),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_calls => ("perf-calls", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_clock_samples => ("perf-clock-samples", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_counts => ("perf-counts", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_cpu_samples => ("perf-cpu-samples", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_exec => ("perf-exec", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_fault_signals => ("perf-fault-signals", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_gup => ("perf-gup", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_inherit => ("perf-inherit", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_inherit_stat => ("perf-inherit-stat", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_mmap => ("perf-mmap", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_output => ("perf-output", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_prctl => ("perf-prctl", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_ring_gup => ("perf-ring-gup", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_sample => ("perf-sample", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_side_band => ("perf-side-band", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_side_band_comm => ("perf-side-band-comm", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_side_band_cpu => ("perf-side-band-cpu", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_side_band_exec => ("perf-side-band-exec", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON, and it
        // changes its real user ID.
        perf_side_band_exec_unsafe => ("perf-side-band-exec-unsafe", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_side_band_namespaces => ("perf-side-band-namespaces", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_side_band_switch => ("perf-side-band-switch", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_software => ("perf-software", "perf", root),
        // Its events need CAP_PERFMON, and it writes a sysctl.
        perf_throttle => ("perf-throttle", "perf", root),
        // Its events of the kernel and of CPUs need CAP_PERFMON.
        perf_wakeup => ("perf-wakeup", "perf", root),
        // Hangs terminals up.
        poll_keys => ("poll-keys", "poll-keys", root),
        // Makes a network namespace with its loopback up (CAP_SYS_ADMIN,
        // CAP_NET_ADMIN).
        poll_normal_bits => ("poll-normal-bits", "poll-normal-bits", root),
        poll_standard_streams => ("poll-standard-streams", "poll-standard-streams"),
        // Asks as other users and mounts file systems.
        proc_access => ("proc-access", "proc-access", root),
        // An ended task's directories are root's.
        proc_inherited => ("proc-inherited", "proc-inherited", root),
        // Mounts another proc file system (CAP_SYS_ADMIN).
        proc_inodes => ("proc-inodes", "proc-inodes", root),
        // Mounts a tmpfs in a mount namespace of its own (CAP_SYS_ADMIN).
        proc_names => ("proc-names", "proc-names", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        proc_net => ("proc-net", "proc-net", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        proc_net_groups => ("proc-net-groups", "proc-net-groups", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        proc_net_sockets => ("proc-net-sockets", "proc-net-sockets", root),
        // Opens files as other users and changes their owner.
        proc_owners => ("proc-owners", "proc-owners", root),
        // Opens files as other users and changes their owner.
        proc_places => ("proc-places", "proc-places", root),
        // An ended task's files are root's.
        proc_reopened => ("proc-reopened", "proc-reopened", root),
        // Lowers its OOM score, takes other users' credentials and makes user
        // namespaces.
        proc_ring => ("proc-ring", "proc-ring", root),
        // An ended task's files are root's.
        proc_task_gone => ("proc-task-gone", "proc-task-gone", root),
        // Writes files of /proc that only root may, and makes user namespaces.
        proc_vectors => ("proc-vectors", "proc-vectors", root),
        // Mounts proc file systems in PID namespaces of its own, which
        // takes CAP_SYS_ADMIN.
        proc_view_pids => ("proc-view-pids", "proc-view-pids", root),
        processes_access => ("access", "process"),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_address_lifetimes => ("address-lifetimes", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_addresses => ("addresses", "process", root),
        // Makes a user namespace with its capabilities before it becomes an unprivileged user:
        // Ubuntu's AppArmor gives none to one an unprivileged user makes.
        processes_admin => ("admin", "process", root),
        processes_affinity => ("affinity", "process"),
        // Makes a PID namespace.
        processes_affinity_reuse => ("affinity-reuse", "process", root),
        processes_alarm_clocks => ("alarm-clocks", "process"),
        processes_anon_reopen => ("anon-reopen", "process"),
        processes_anon_thp_placement => ("anon-thp-placement", "process"),
        processes_arch_base_bounds => ("arch-base-bounds", "arch-base-bounds"),
        // Becomes another user.
        processes_argument_order => ("argument-order", "argument-order", root),
        processes_autoreap => ("autoreap", "process"),
        processes_beneath => ("beneath", "process"),
        processes_binds => ("binds", "process"),
        // Changes IDs as root.
        processes_capabilities => ("capabilities", "process", root),
        processes_chown => ("chown", "process"),
        processes_chroot => ("chroot", "process"),
        processes_chroot_names => ("chroot-names", "process", root),
        processes_clear_refs => ("clear-refs", "process", root),
        // Sets the auxiliary clocks as root (ENODEV) and as nobody (EPERM).
        processes_clock_aux => ("clock-aux", "process", root),
        // Only master takes what a clock slews off the offset as it moves
        // (d375af5899), where the CI runners' 7.0 takes a second's share at once.
        processes_clock_aux_slew => ("clock-aux-slew", "process", root, latest),
        processes_cloexec => ("cloexec", "process"),
        processes_clone3 => ("clone3", "process"),
        // Only master has clone3's CLONE_AUTOREAP and CLONE_NNP
        // (a2900f5aa4), which the CI runners' 7.0 refuses (EINVAL).
        processes_clone3_latest => ("clone3-latest", "process", latest),
        processes_clone_tls_bounds => ("clone-tls-bounds", "clone-tls-bounds"),
        processes_context_switches => ("context-switches", "process"),
        processes_contexts => ("contexts", "process"),
        // Changes IDs as root.
        processes_core_credentials => ("core-credentials", "process", root),
        processes_core_dump => ("core-dump", "process"),
        processes_core_dump_faults => ("core-dump-faults", "process"),
        processes_core_filter => ("core-filter", "process"),
        processes_core_mappings => ("core-mappings", "process"),
        processes_cpu_clock_ids => ("cpu-clock-ids", "process"),
        processes_cpu_clock_running => ("cpu-clock-running", "process"),
        processes_cpu_clocks => ("cpu-clocks", "process"),
        processes_cpu_itimer => ("cpu-itimer", "process"),
        processes_cpu_sleep => ("cpu-sleep", "process"),
        processes_cpu_sleep_others => ("cpu-sleep-others", "process"),
        processes_cpu_state => ("cpu-state", "process"),
        processes_cpu_timer => ("cpu-timer", "process"),
        processes_cpu_timer_others => ("cpu-timer-others", "process"),
        // Changes IDs as root.
        processes_credentials => ("credentials", "process", root),
        // Fills the machine's share of deadline tasks, by Linux master's rules.
        processes_deadline_left => ("deadline-left", "process", root, latest),
        // `sched_getattr` with SCHED_GETATTR_FLAG_DL_DYNAMIC, as in master.
        processes_deadline_wake => ("deadline-wake", "process", root, latest),
        processes_descriptor_links => ("descriptor-links", "descriptor-links", root),
        processes_dev_shm => ("dev-shm", "process"),
        processes_dev_tty_node => ("dev-tty-node", "process"),
        processes_dgram => ("dgram", "process"),
        processes_dontneed_read_only_segment => ("dontneed-read-only-segment", "process"),
        processes_dump_min_sysctls => ("dump-min-sysctls", "process"),
        processes_dynamic => ("dynamic", "dynamic"),
        processes_dynamic_exec => ("dynamic-exec", "process", root),
        processes_dynamic_glibc => ("dynamic-glibc", "dynamic-glibc"),
        processes_dynamic_no_pie => ("dynamic-no-pie", "dynamic-no-pie"),
        processes_enoent => ("enoent", "process"),
        processes_etxtbsy => ("etxtbsy", "process"),
        processes_exec => ("exec", "process"),
        processes_exec_arguments => ("exec-arguments", "process"),
        processes_exec_io => ("exec-io", "process"),
        processes_exec_names => ("exec-names", "process"),
        processes_exec_pending => ("exec-pending", "exec-pending"),
        processes_exec_thread_exit => ("exec-thread-exit", "exec-thread-exit"),
        processes_exec_truncated => ("exec-truncated", "process"),
        processes_execveat => ("execveat", "process"),
        processes_exit_cont => ("exit-cont", "process"),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_ext_ack_address_lifetimes => ("ext-ack-address-lifetimes", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_ext_ack_addresses => ("ext-ack-addresses", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_ext_ack_generic_netlink => ("ext-ack-generic-netlink", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_ext_ack_link_attributes => ("ext-ack-link-attributes", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_ext_ack_monitor => ("ext-ack-monitor", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_ext_ack_neighbour_changes => ("ext-ack-neighbour-changes", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_ext_ack_neighbour_requests => ("ext-ack-neighbour-requests", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_ext_ack_netlink => ("ext-ack-netlink", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_ext_ack_netlink_strict => ("ext-ack-netlink-strict", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_ext_ack_route_dump => ("ext-ack-route-dump", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_ext_ack_route_input => ("ext-ack-route-input", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_ext_ack_route_metrics => ("ext-ack-route-metrics", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_ext_ack_route_selectors => ("ext-ack-route-selectors", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_ext_ack_routes => ("ext-ack-routes", "process", root),
        processes_fault_around => ("fault-around", "process"),
        processes_fault_order => ("fault-order", "process"),
        processes_fd_attributes => ("fd-attributes", "process"),
        processes_fifo => ("fifo", "process"),
        // Changes a FIFO's owner as root.
        processes_fifo_modes => ("fifo-modes", "fifo-modes", root),
        // Changes IDs as root.
        processes_file_capabilities => ("file-capabilities", "process", root),
        processes_file_code => ("file-code", "process"),
        // Writes fs.leases-enable and fs.lease-break-time, then becomes an unprivileged user.
        processes_file_leases => ("file-leases", "process", root),
        processes_file_mapping_end => ("file-mapping-end", "process"),
        processes_fionread => ("fionread", "process"),
        processes_fork => ("fork", "process"),
        processes_fork_copy_on_write => ("fork-copy-on-write", "process"),
        processes_fork_page_tables => ("fork-page-tables", "process"),
        processes_fsize_limit => ("fsize-limit", "process"),
        processes_futex2 => ("futex2", "process"),
        processes_futex_file_key => ("futex-file-key", "process"),
        processes_futex_hash => ("futex-hash", "process"),
        processes_futex_pi => ("futex-pi", "process"),
        processes_futex_pi_deadlock => ("futex-pi-deadlock", "process"),
        processes_futex_pi_exec => ("futex-pi-exec", "process"),
        processes_futex_pi_lender => ("futex-pi-lender", "process"),
        processes_futex_pi_other_process => ("futex-pi-other-process", "process"),
        processes_futex_pi_priority => ("futex-pi-priority", "process"),
        processes_futex_requeue => ("futex-requeue", "process"),
        processes_futex_requeue_pi => ("futex-requeue-pi", "process"),
        // Linux master unlocks with FUTEX_ROBUST_UNLOCK, which 7.0 does not
        // know (ENOSYS).
        processes_futex_robust_unlock => ("futex-robust-unlock", "process", latest),
        processes_futex_shared => ("futex-shared", "process"),
        // Its waiters take real-time policies, which a user without RLIMIT_RTPRIO may not.
        processes_futex_wait_priority => ("futex-wait-priority", "process", root),
        processes_futex_wake_op => ("futex-wake-op", "process"),
        processes_generated_binds => ("generated-binds", "process"),
        processes_generated_changes => ("generated-changes", "process"),
        // Changes /dev/full's mode and owner as root, then opens it as nobody.
        processes_generated_dev_nodes => ("generated-dev-nodes", "process", root),
        processes_generated_enotdir => ("generated-enotdir", "process"),
        processes_generated_link_names => ("generated-link-names", "process"),
        // Makes, removes and renames names in /proc as root, then becomes nobody.
        processes_generated_name_errors => ("generated-name-errors", "process", root),
        processes_generated_noexec => ("generated-noexec", "process"),
        processes_generated_rooted_links => ("generated-rooted-links", "process"),
        processes_generic_ioctl => ("generic-ioctl", "process"),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_generic_netlink => ("generic-netlink", "process", root),
        processes_gone_leader_files => ("gone-leader-files", "process"),
        processes_grows_down => ("grows-down", "process"),
        processes_hiwater => ("hiwater", "process"),
        processes_ids => ("ids", "process"),
        processes_ignore_discards => ("ignore-discards", "process"),
        processes_ignored_signal_sent_waits => ("ignored-signal-sent-waits", "ignored-signals"),
        processes_ignored_signal_traced => ("ignored-signal-traced", "ignored-signals"),
        processes_ignored_signal_wait => ("ignored-signal-wait", "process"),
        processes_ignored_signal_waited => ("ignored-signal-waited", "ignored-signals"),
        processes_ignored_signal_waits => ("ignored-signal-waits", "ignored-signals"),
        processes_ignored_start => ("ignored-start", "ignored-start"),
        // Brings up the loopback of a network namespace of its own.
        processes_inet_defer_accept => ("inet-defer-accept", "inet-defer-accept", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_inet_diag => ("inet-diag", "process", root),
        // Brings up the loopback of a network namespace of its own.
        processes_inet_kept_options => ("inet-kept-options", "inet-kept-options", root),
        // Brings up the loopback of a network namespace of its own.
        processes_inet_port_options => ("inet-port-options", "inet-port-options", root),
        processes_init_queued => ("init-queued", "init-signals"),
        processes_init_signals => ("init-signals", "init-signals"),
        processes_interpreter_links => ("interpreter-links", "interpreter-links"),
        processes_io_uring => ("io-uring", "process"),
        // Changes its effective user (CAP_SETUID).
        processes_io_uring_async_credentials => ("io-uring-async-credentials", "process", root),
        processes_io_uring_bpf_filter => ("io-uring-bpf-filter", "process"),
        processes_io_uring_buffers => ("io-uring-buffers", "process"),
        processes_io_uring_buffers2 => ("io-uring-buffers2", "process"),
        processes_io_uring_cancel => ("io-uring-cancel", "process"),
        processes_io_uring_exit => ("io-uring-exit", "process"),
        processes_io_uring_files => ("io-uring-files", "process"),
        processes_io_uring_fs => ("io-uring-fs", "process"),
        processes_io_uring_held_buffer => ("io-uring-held-buffer", "process"),
        processes_io_uring_held_tag => ("io-uring-held-tag", "process"),
        processes_io_uring_message => ("io-uring-message", "process"),
        processes_io_uring_min_wait => ("io-uring-min-wait", "process"),
        processes_io_uring_multishot => ("io-uring-multishot", "process"),
        processes_io_uring_net => ("io-uring-net", "process"),
        processes_io_uring_personality => ("io-uring-personality", "process"),
        processes_io_uring_pinned => ("io-uring-pinned", "process"),
        processes_io_uring_placement => ("io-uring-placement", "process"),
        processes_io_uring_poll => ("io-uring-poll", "process"),
        processes_io_uring_poll_add => ("io-uring-poll-add", "process"),
        // Its network namespace needs CAP_SYS_ADMIN.
        processes_io_uring_poll_retry => ("io-uring-poll-retry", "process", root),
        processes_io_uring_private_map => ("io-uring-private-map", "process"),
        processes_io_uring_recv_waitall => ("io-uring-recv-waitall", "process"),
        processes_io_uring_restrictions => ("io-uring-restrictions", "process"),
        processes_io_uring_ring_fds => ("io-uring-ring-fds", "process"),
        processes_io_uring_ring_poll => ("io-uring-ring-poll", "process"),
        processes_io_uring_splice => ("io-uring-splice", "process"),
        processes_io_uring_task_work => ("io-uring-task-work", "process"),
        processes_io_uring_timeout => ("io-uring-timeout", "process"),
        processes_io_uring_transfers => ("io-uring-transfers", "process"),
        processes_ipc_sysctl => ("ipc-sysctl", "process", root),
        processes_itimer => ("itimer", "process"),
        processes_job_stop => ("job-stop", "process"),
        processes_kcmp => ("kcmp", "process"),
        processes_kernel_info => ("kernel-info", "process"),
        processes_kernel_init_pdeath_blocked => ("kernel-init-pdeath-blocked", "kernel-init-signals"),
        processes_kernel_init_pdeath_handled => ("kernel-init-pdeath-handled", "kernel-init-signals"),
        processes_kernel_init_signals => ("kernel-init-signals", "kernel-init-signals"),
        processes_kernel_init_sigurg => ("kernel-init-sigurg", "kernel-init-signals"),
        processes_kernel_init_traced => ("kernel-init-traced", "kernel-init-signals"),
        processes_kernel_sysctl => ("kernel-sysctl", "process", root),
        processes_kill_before_sleep => ("kill-before-sleep", "process"),
        processes_kill_group => ("kill-group", "process"),
        processes_landlock => ("landlock", "process"),
        // LANDLOCK_PERMISSION_CAPABILITY_USE (Landlock's ABI version 12). Uses
        // capabilities, as root.
        processes_landlock_capabilities => ("landlock-capabilities", "landlock-latest", root, latest),
        // Mounts in a mount namespace of its own, which takes CAP_SYS_ADMIN.
        processes_landlock_exec_by_link => ("landlock-exec-by-link", "landlock-exec-by-link", root),
        // A mount namespace of its own, and AT_EMPTY_PATH, as root.
        processes_landlock_first_name => ("landlock-first-name", "landlock-first-name", root),
        // Mounts file systems, as root.
        processes_landlock_links => ("landlock-links", "landlock-links", root),
        // Mounts in mount namespaces of its own, which needs CAP_SYS_ADMIN.
        processes_landlock_links_of_proc => ("landlock-links-of-proc", "landlock-links-of-proc", root),
        // LANDLOCK_PERMISSION_NAMESPACE_USE (Landlock's ABI version 12). Makes
        // namespaces, as root.
        processes_landlock_namespaces => ("landlock-namespaces", "landlock-latest", root, latest),
        // LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS (Landlock's ABI version 11).
        processes_landlock_new_privs => ("landlock-new-privs", "landlock-latest", latest),
        // Mounts in mount namespaces of its own, which needs CAP_SYS_ADMIN.
        processes_landlock_past_links => ("landlock-past-links", "landlock-past-links", root),
        // Mounts file systems, as root.
        processes_landlock_places => ("landlock-places", "landlock-places", root),
        processes_landlock_proc_memory => ("landlock-proc-memory", "process", root),
        // Mounts file systems, as root.
        processes_landlock_terminal => ("landlock-terminal", "landlock-terminal", root),
        // Mounts in mount namespaces of its own, which needs CAP_SYS_ADMIN.
        processes_landlock_truncate_links => ("landlock-truncate-links", "landlock-truncate-links", root),
        // UDP ports and the quiet masks (Landlock's ABI version 10). Makes a
        // network namespace, as root.
        processes_landlock_udp => ("landlock-udp", "landlock-latest", root, latest),
        // LANDLOCK_ACCESS_FS_RESOLVE_UNIX (Landlock's ABI version 9).
        processes_landlock_unix => ("landlock-unix", "landlock-latest", latest),
        processes_late_handler => ("late-handler", "process"),
        processes_leader_exit_status => ("leader-exit-status", "process"),
        processes_leader_zombie_task => ("leader-zombie-task", "process"),
        // Changes IDs as root.
        processes_limit_permissions => ("limit-permissions", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_link_attributes => ("link-attributes", "process", root),
        processes_link_path => ("link-path", "process"),
        // Opens files of root through the links of `/proc`, as root and as a user.
        processes_link_permission => ("link-permission", "link-permission", root),
        processes_listing_copy_out => ("listing-copy-out", "process"),
        processes_listings => ("listings", "process"),
        processes_loadavg_running => ("loadavg-running", "process"),
        processes_lock_state => ("lock-state", "process"),
        // Mounts file systems and changes IDs as root.
        processes_long_names => ("long-names", "long-names", root),
        processes_long_waits => ("long-waits", "process"),
        // Becomes an unprivileged user, and its checks depend on CAP_SYS_RAWIO.
        processes_low_segment => ("low-segment", "process", root),
        // Makes an IPC namespace as root.
        processes_made_file_status => ("made-file-status", "made-file-status", root),
        processes_madvise_advice => ("madvise-advice", "process"),
        processes_madvise_collapse => ("madvise-collapse", "process"),
        processes_madvise_collapse_shmem => ("madvise-collapse-shmem", "process"),
        processes_madvise_fork => ("madvise-fork", "process"),
        processes_madvise_guard => ("madvise-guard", "process"),
        processes_madvise_lazy => ("madvise-lazy", "process"),
        processes_madvise_remove => ("madvise-remove", "process"),
        // Becomes nobody for its names.
        processes_magic_link_names => ("magic-link-names", "process", root),
        processes_map_count => ("map-count", "process", root),
        // Becomes nobody, without CAP_IPC_LOCK.
        processes_map_locked_order => ("map-locked-order", "process", root),
        processes_maps_in_pieces => ("maps-in-pieces", "maps-in-pieces"),
        // Reads maps across a chroot.
        processes_maps_root => ("maps-root", "process", root),
        processes_max_map_count => ("max-map-count", "process"),
        processes_maxrss => ("maxrss", "process"),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_mctp_sockets => ("mctp-sockets", "process", root),
        processes_membarrier => ("membarrier", "process"),
        processes_memfd_hugetlb => ("memfd-hugetlb", "process"),
        processes_memfd_secret => ("memfd-secret", "process"),
        processes_memfd_secret_memlock => ("memfd-secret-memlock", "process"),
        processes_memfd_truncate => ("memfd-truncate", "process"),
        processes_memory_locks => ("memory-locks", "process"),
        processes_mempolicy => ("mempolicy", "process"),
        processes_mincore => ("mincore", "process"),
        processes_mlock_private_copy => ("mlock-private-copy", "process"),
        processes_mmap_32bit => ("mmap-32bit", "process"),
        processes_mmap_hugetlb => ("mmap-hugetlb", "process"),
        processes_mmap_low => ("mmap-low", "process"),
        processes_mmap_types => ("mmap-types", "process"),
        processes_mmsg => ("mmsg", "process"),
        processes_modify_ldt => ("modify-ldt", "process"),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_monitor => ("monitor", "process", root),
        processes_mount_escape => ("mount-escape", "process"),
        // Runs a program of another user's on its own mounts.
        processes_mount_flags => ("mount-flags", "process", root),
        processes_mount_names => ("mount-names", "process"),
        processes_mounts => ("mounts", "process"),
        processes_moves => ("moves", "process"),
        processes_mprotect_checks => ("mprotect-checks", "process"),
        processes_mrelease => ("mrelease", "process"),
        processes_mrelease_fatal => ("mrelease-fatal", "process"),
        processes_mseal => ("mseal", "process"),
        // Makes an IPC namespace of its own, for its counts.
        processes_msg => ("msg", "process", root),
        processes_named_fifo_statfs => ("named-fifo-statfs", "process"),
        // Makes namespaces, and goes through the machine's mount namespaces.
        processes_namespace_ioctls => ("namespace-ioctls", "process", root),
        // Makes namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_namespaces => ("namespaces", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        // Master gives each namespace its own neighbour tables, and so its
        // own `default` under ipv4/neigh and ipv6/neigh; 7.0 only the first.
        processes_neigh_sysctl => ("neigh-sysctl", "process", root, latest),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_neighbour_ageing => ("neighbour-ageing", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_neighbour_changes => ("neighbour-changes", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_neighbour_requests => ("neighbour-requests", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_neighbours => ("neighbours", "process", root),
        // Makes namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_net_namespaces => ("net-namespaces", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_net_sysctl => ("net-sysctl", "process", root),
        // Makes namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_netlink => ("netlink", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_netlink_strict => ("netlink-strict", "process", root),
        // Makes a network namespace.
        processes_netstat => ("netstat", "process", root),
        // Makes a network namespace. Linux master's MPTcpExt has ten items
        // that 7.0's has not (among them 3420c0fd7e's and e468d37118's).
        processes_netstat_latest => ("netstat-latest", "process", root, latest),
        // Makes files as a member of a group and as another user, which takes root to be both.
        processes_new_file_modes => ("new-file-modes", "new-file-modes", root),
        processes_no_name => ("no-name", "process"),
        processes_nofile_limit => ("nofile-limit", "process"),
        processes_noncanon_access => ("noncanon-access", "noncanon-access"),
        processes_noncanon_jump => ("noncanon-jump", "noncanon-jump"),
        processes_nosymfollow => ("nosymfollow", "process"),
        // Makes PID namespaces, and its writes ask for capabilities.
        processes_ns_last_pid => ("ns-last-pid", "process", root),
        processes_numa_maps => ("numa-maps", "process"),
        processes_offset => ("offset", "process"),
        processes_old_forms => ("old-forms", "process"),
        processes_old_times => ("old-times", "process"),
        processes_open_flags => ("open-flags", "process"),
        // Copies mounts with OPEN_TREE_CLONE, which needs CAP_SYS_ADMIN.
        processes_open_tree_links => ("open-tree-links", "open-tree-links", root),
        processes_open_tree_removed => ("open-tree-removed", "open-tree-removed", root),
        processes_orphaned_group => ("orphaned-group", "process"),
        processes_overcommit_guess => ("overcommit-guess", "process"),
        processes_overcommit_sysctl => ("overcommit-sysctl", "process"),
        processes_page_faults => ("page-faults", "process"),
        processes_page_faults_live => ("page-faults-live", "process"),
        processes_page_nodes => ("page-nodes", "process"),
        // Becomes an unprivileged user.
        processes_pagemap => ("pagemap", "process", root),
        processes_path_flags => ("path-flags", "process", root),
        processes_pdeath_thread => ("pdeath-thread", "pdeath-thread"),
        processes_pdeathsig => ("pdeathsig", "process"),
        // Changes IDs as root.
        processes_peer_credentials => ("peer-credentials", "process", root),
        // Changes IDs as root.
        processes_permissions => ("permissions", "process", root),
        processes_personality => ("personality", "process"),
        // Maps page 0.
        processes_personality_layout => ("personality-layout", "process", root),
        processes_pgid => ("pgid", "process"),
        processes_pgid_exec => ("pgid-exec", "process"),
        // Makes a user namespace whose root has capabilities, and writes the
        // first namespace's value back as root.
        processes_pid_max => ("pid-max", "process", root),
        // Makes PID namespaces.
        processes_pid_namespace => ("pid-namespace", "process", root),
        // Makes PID and mount namespaces, and mounts a proc file system.
        processes_pid_namespace_kept => ("pid-namespace-kept", "process", root),
        // Makes namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_pid_namespaces => ("pid-namespaces", "process", root),
        // Makes PID namespaces.
        processes_pid_set_tid => ("pid-set-tid", "process", root),
        processes_pidfd_fdinfo => ("pidfd-fdinfo", "process"),
        processes_pidfd_getfd => ("pidfd-getfd", "process"),
        processes_pidfd_info => ("pidfd-info", "process"),
        // Makes namespaces, and its checks depend on CAP_SYS_PTRACE.
        processes_pidfd_namespaces => ("pidfd-namespaces", "process", root),
        // Makes PID namespaces.
        processes_pidfd_scope => ("pidfd-scope", "pidfd-scope", root),
        processes_pio => ("pio", "process"),
        processes_pipe_async => ("pipe-async", "process"),
        processes_pipe_packets => ("pipe-packets", "process"),
        processes_pipe_reopen => ("pipe-reopen", "process"),
        processes_pipe_size => ("pipe-size", "process"),
        processes_pipe_times => ("pipe-times", "pipe-times"),
        processes_pipe_user_pages => ("pipe-user-pages", "process", root),
        processes_pkey => ("pkey", "process"),
        processes_poll => ("poll", "process"),
        processes_poll_default => ("poll-default", "process"),
        processes_poll_limit => ("poll-limit", "process"),
        processes_port_access => ("port-access", "process"),
        processes_posix_timer => ("posix-timer", "process"),
        processes_prctl => ("prctl", "process"),
        // Turns KSM on for every mapping, as nobody too, across a fork and an exec.
        processes_prctl_memory_merge => ("prctl-memory-merge", "process", root),
        processes_priority => ("priority", "process"),
        processes_private => ("private", "process"),
        processes_private_file_mapping => ("private-file-mapping", "process"),
        processes_proc_arch_status => ("proc-arch-status", "process"),
        processes_proc_at_read => ("proc-at-read", "process"),
        // Writes an autogroup's nice value as another user.
        processes_proc_autogroup => ("proc-autogroup", "process", root),
        processes_proc_block_size => ("proc-block-size", "process"),
        // Makes user namespaces, then becomes an unprivileged user.
        processes_proc_cgroup_ids => ("proc-cgroup-ids", "process", root),
        processes_proc_children => ("proc-children", "process"),
        processes_proc_copy => ("proc-copy", "process", root),
        processes_proc_cover => ("proc-cover", "process", root),
        processes_proc_cpuinfo => ("proc-cpuinfo", "process"),
        // Reads links from a chroot of its own mount namespace.
        processes_proc_fd_links => ("proc-fd-links", "process", root),
        // Reads a process's maps, descriptors, auxv, pagemap or io as other users, or makes it
        // another user's.
        processes_proc_io => ("proc-io", "process", root),
        processes_proc_io_faults => ("proc-io-faults", "process"),
        // Reads a process's files as nobody, while it runs and as a zombie, which are root's.
        processes_proc_ksm => ("proc-ksm", "process", root),
        processes_proc_links => ("proc-links", "process"),
        processes_proc_locks => ("proc-locks", "process"),
        // Changes a set login user, then becomes an unprivileged user.
        processes_proc_login => ("proc-login", "process", root),
        // Follows a link as root, then reads them as an unprivileged user.
        processes_proc_map_files => ("proc-map-files", "process", root),
        // Follows links, which takes CAP_SYS_ADMIN, and makes a BPF map.
        processes_proc_map_files_links => ("proc-map-files-links", "process", root),
        processes_proc_maps => ("proc-maps", "process", root),
        processes_proc_mem => ("proc-mem", "process", root),
        // Changes modes and owners of /proc's own files, on proc file systems it mounts.
        processes_proc_modes => ("proc-modes", "process", root),
        // Reaches /proc's own files with other modes in many ways, on proc file systems it mounts.
        processes_proc_modes_reached => ("proc-modes-reached", "process", root),
        // Mounts proc file systems, which takes CAP_SYS_ADMIN.
        processes_proc_mount => ("proc-mount", "process", root),
        // Reads mountstats against mounts, as nobody, in a namespace of its own and ended.
        processes_proc_mountstats => ("proc-mountstats", "process", root),
        // Changes modes and owners of the files in /proc/net, in a network namespace of its own.
        processes_proc_net_modes => ("proc-net-modes", "process", root),
        // Sets an oom_score_adj below 0, then becomes an unprivileged user.
        processes_proc_oom => ("proc-oom", "process", root),
        // Goes through a process's descriptors as another user.
        processes_proc_other_fd_paths => ("proc-other-fd-paths", "process", root),
        // Reads a process's maps, descriptors, auxv, pagemap or io as other users, or makes it
        // another user's.
        processes_proc_other_fds => ("proc-other-fds", "process", root),
        processes_proc_other_files => ("proc-other-files", "process"),
        // Reads a process's maps, descriptors, auxv, pagemap or io as other users, or makes it
        // another user's.
        processes_proc_other_limits => ("proc-other-limits", "process", root),
        // Reads a process's maps, descriptors, auxv, pagemap or io as other users, or makes it
        // another user's.
        processes_proc_other_maps => ("proc-other-maps", "process", root),
        processes_proc_other_mounts => ("proc-other-mounts", "process"),
        // Reads a process's maps, descriptors, auxv, pagemap or io as other users, or makes it
        // another user's.
        processes_proc_other_pagemap => ("proc-other-pagemap", "process", root),
        processes_proc_own_at_read => ("proc-own-at-read", "process"),
        processes_proc_own_files => ("proc-own-files", "process"),
        // Reads a process's maps, descriptors, auxv, pagemap or io as other users, or makes it
        // another user's.
        processes_proc_owner_rename => ("proc-owner-rename", "process", root),
        // Becomes an unprivileged user.
        processes_proc_owners => ("proc-owners", "process", root),
        // Reads root's patch_state as another user.
        processes_proc_patch_state => ("proc-patch-state", "process", root),
        // Reads a process's personality and wchan as other users.
        processes_proc_personality_wchan => ("proc-personality-wchan", "process", root),
        // Remounts /dev and a proc file system, mounts devtmpfs again, which takes
        // CAP_SYS_ADMIN, and reads as nobody.
        processes_proc_remount => ("proc-remount", "process", root),
        // Sets real-time policies, and writes its sched as another user.
        processes_proc_sched => ("proc-sched", "process", root),
        // Reads root's schedstat as another user.
        processes_proc_schedstat => ("proc-schedstat", "process", root),
        processes_proc_seek => ("proc-seek", "process"),
        processes_proc_self_link => ("proc-self-link", "process"),
        processes_proc_sizes => ("proc-sizes", "process"),
        processes_proc_stat_counters => ("proc-stat-counters", "process"),
        processes_proc_stat_counts => ("proc-stat-counts", "process"),
        // Reads a child's stat as another user.
        processes_proc_stat_exit_code => ("proc-stat-exit-code", "process", root),
        // Sets real-time and deadline policies.
        processes_proc_stat_sched => ("proc-stat-sched", "process", root),
        processes_proc_status => ("proc-status", "process"),
        // Reads a child's syscall file as another user.
        processes_proc_syscall => ("proc-syscall", "process", root),
        processes_proc_system => ("proc-system", "process"),
        processes_proc_timers => ("proc-timers", "process"),
        // Sets a real-time policy, then becomes an unprivileged user.
        processes_proc_timerslack => ("proc-timerslack", "process", root),
        processes_process_vm => ("process-vm", "process"),
        processes_propagation => ("propagation", "process"),
        // Makes files of other users, and opens, links and follows them as two
        // users, root in a mount namespace of its own.
        processes_protected_names => ("protected-names", "process", root),
        // Makes a network namespace.
        processes_protocols => ("protocols", "process", root),
        processes_ptrace_stop_exit_code => ("ptrace-stop-exit-code", "process"),
        processes_ptrace_stop_signal => ("ptrace-stop-signal", "process"),
        processes_read_modify_write => ("read-modify-write", "read-modify-write"),
        processes_relative_magic_links => ("relative-magic-links", "process"),
        processes_remounts => ("remounts", "process"),
        processes_rename_names => ("rename-names", "process"),
        processes_reparent => ("reparent", "process"),
        // As root, then as a user who may not look at another process.
        processes_resolve_cached => ("resolve-cached", "resolve-cached", root),
        processes_rlimit => ("rlimit", "process"),
        processes_rlimit_cpu => ("rlimit-cpu", "process"),
        processes_robust_list => ("robust-list", "process"),
        processes_robust_pending_wake => ("robust-pending-wake", "process"),
        // Linux master (since 7.2, 6d4514ca9c) passes a wake on from an ending
        // thread's pending futex that another holds without FUTEX_WAITERS;
        // 7.0 does not.
        processes_robust_pending_wake_held => ("robust-pending-wake-held", "process", latest),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_route_dump => ("route-dump", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_route_input => ("route-input", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_route_metrics => ("route-metrics", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_route_selectors => ("route-selectors", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_route_through_lo => ("route-through-lo", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_routes => ("routes", "process", root),
        processes_rseq => ("rseq", "process"),
        processes_sa_immutable => ("sa-immutable", "sa-immutable"),
        processes_scheduling => ("scheduling", "process"),
        // Sets real-time and deadline policies.
        processes_scheduling_set => ("scheduling-set", "process", root),
        processes_scm_garbage => ("scm-garbage", "process"),
        processes_scm_rights => ("scm-rights", "process"),
        // Changes IDs as root.
        processes_script_exec => ("script-exec", "process", root),
        processes_seccomp => ("seccomp", "process"),
        processes_seccomp_notify => ("seccomp-notify", "process"),
        processes_segment_pages => ("segment-pages", "process"),
        processes_segment_registers => ("segment-registers", "process"),
        processes_select => ("select", "process"),
        processes_sem => ("sem", "process"),
        // Changes IDs as root.
        processes_semaphore_undo_refused => ("semaphore-undo-refused", "semaphore-undo-refused", root),
        processes_seqpacket => ("seqpacket", "process"),
        processes_session => ("session", "process"),
        // Changes IDs as root.
        processes_set_id_writes => ("set-id-writes", "process", root),
        processes_setattrs => ("setattrs", "process"),
        processes_setfl_checks => ("setfl-checks", "process"),
        processes_setfl_kinds => ("setfl-kinds", "process"),
        // Changes IDs as root.
        processes_setuid => ("setuid", "process", root),
        processes_shared => ("shared", "process"),
        processes_shared_file_mapping => ("shared-file-mapping", "process"),
        processes_shm => ("shm", "process"),
        processes_shm_hugetlb => ("shm-hugetlb", "process"),
        processes_shmem_fault_charge => ("shmem-fault-charge", "process"),
        processes_shmem_populate => ("shmem-populate", "process"),
        // Makes a network namespace as root.
        processes_shut_for_reading => ("shut-for-reading", "shut-for-reading", root),
        // Changes IDs as root.
        processes_sigio_owner => ("sigio-owner", "sigio-owner", root),
        processes_signal => ("signal", "process"),
        processes_signal_decided => ("signal-decided", "signal-decided"),
        processes_signal_decided_aside => ("signal-decided-aside", "signal-decided"),
        processes_signal_decided_notice => ("signal-decided-notice", "signal-decided"),
        processes_signal_decided_timer => ("signal-decided-timer", "signal-decided"),
        processes_signal_each => ("signal-each", "signal-each", root),
        processes_signal_each_whom => ("signal-each-whom", "signal-each", root),
        processes_signal_fatal => ("signal-fatal", "signal-fatal"),
        processes_signal_fatal_again => ("signal-fatal-again", "signal-fatal"),
        // How long a thread stays in its exit stop is Linux master's; the CI
        // runner's kernel was not asked.
        processes_signal_fatal_core => ("signal-fatal-core", "signal-fatal", latest),
        processes_signal_fatal_full => ("signal-fatal-full", "signal-fatal"),
        processes_signal_fatal_race => ("signal-fatal-race", "signal-fatal"),
        processes_signal_io => ("signal-io", "process"),
        processes_signal_io_wait => ("signal-io-wait", "process"),
        // Changes IDs as root.
        processes_signal_permissions => ("signal-permissions", "process", root),
        processes_signal_restart => ("signal-restart", "process"),
        processes_signal_sender => ("signal-sender", "process"),
        processes_signal_threads => ("signal-threads", "signal-threads"),
        processes_signal_userns => ("signal-userns", "signal-userns"),
        processes_sigqueue => ("sigqueue", "process"),
        processes_sigsuspend => ("sigsuspend", "process"),
        processes_sigsuspend_stop => ("sigsuspend-stop", "process"),
        processes_slash_names => ("slash-names", "process", root),
        // Only Linux master has OPENAT2_REGULAR; opens as another user too, as root.
        processes_slash_regular => ("slash-regular", "process", root, latest),
        processes_slashes => ("slashes", "process"),
        processes_smaps_flags => ("smaps-flags", "process"),
        processes_smaps_rollup => ("smaps-rollup", "process"),
        processes_smaps_shared_memory => ("smaps-shared-memory", "smaps-shared-memory"),
        // Makes a network namespace.
        processes_snmp => ("snmp", "process", root),
        // Makes a network namespace.
        processes_snmp_tcp => ("snmp-tcp", "process", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_sock_diag => ("sock-diag", "process", root),
        processes_socket_addresses => ("socket-addresses", "process"),
        // Makes a network namespace.
        processes_socket_cookies => ("socket-cookies", "process", root),
        processes_socket_credentials => ("socket-credentials", "process"),
        processes_socket_flags => ("socket-flags", "process"),
        processes_socket_links => ("socket-links", "socket-links"),
        // Makes a network namespace, and its last rows run as a user without
        // CAP_NET_RAW or CAP_NET_ADMIN.
        processes_socket_marks => ("socket-marks", "socket-marks", root),
        processes_socket_oob => ("socket-oob", "process"),
        processes_socket_options => ("socket-options", "process"),
        // Changes IDs as root.
        processes_socket_owners => ("socket-owners", "process", root),
        processes_socket_parts => ("socket-parts", "process"),
        processes_socket_passrights => ("socket-passrights", "process"),
        processes_socket_passsec => ("socket-passsec", "process"),
        processes_socket_peek_off => ("socket-peek-off", "process"),
        processes_socket_pidfd => ("socket-pidfd", "process"),
        processes_socket_rcvlowat => ("socket-rcvlowat", "process"),
        processes_socket_timeouts => ("socket-timeouts", "process"),
        // Makes a network namespace (so as root) for its TCP connection.
        processes_socket_timeouts_ended => ("socket-timeouts-ended", "process", root),
        processes_socket_timestamp => ("socket-timestamp", "process"),
        processes_socket_timestamping => ("socket-timestamping", "process"),
        // Makes its internet sockets in a network namespace of its own, so as
        // root; no row needs privilege else.
        processes_sockprotoname => ("sockprotoname", "process", root),
        // Makes a network namespace.
        processes_sockstat => ("sockstat", "process", root),
        processes_sparse => ("sparse", "process"),
        processes_stack_vma => ("stack-vma", "process"),
        processes_stat_copy_out => ("stat-copy-out", "process"),
        processes_statfs => ("statfs", "process"),
        processes_status_memory => ("status-memory", "process"),
        processes_status_space => ("status-space", "process"),
        processes_statx_attributes => ("statx-attributes", "process"),
        processes_stdio_flags => ("stdio-flags", "process"),
        processes_stop_cont_handler => ("stop-cont-handler", "process"),
        processes_stop_restart => ("stop-restart", "process"),
        processes_straddle_copy_out => ("straddle-copy-out", "process"),
        processes_symlink_magic_links => ("symlink-magic-links", "process"),
        processes_sysctl_constants => ("sysctl-constants", "process"),
        processes_sysctl_limits => ("sysctl-limits", "process"),
        processes_sysinfo => ("sysinfo", "process"),
        // Makes IPC and PID namespaces, for its IDs and PIDs.
        processes_sysvipc_proc => ("sysvipc-proc", "process", root),
        processes_terminal_echoes => ("terminal-echoes", "terminal-echoes"),
        processes_thread_caps_status => ("thread-caps-status", "process"),
        processes_thread_name => ("thread-name", "process"),
        processes_thread_own_counters => ("thread-own-counters", "process"),
        // Signals a root process's thread as nobody.
        processes_thread_signals => ("thread-signals", "process", root),
        processes_time_calls => ("time-calls", "process"),
        // Makes a time namespace and enters it.
        processes_time_namespace_sharers => ("time-namespace-sharers", "process", root),
        // Makes a time namespace with offsets and waits to absolute times in it.
        processes_time_offset_waits => ("time-offset-waits", "process", root),
        // Makes time namespaces, and its writes depend on CAP_SYS_TIME.
        processes_time_offsets => ("time-offsets", "process", root),
        processes_time_set => ("time-set", "process"),
        processes_timer_cont => ("timer-cont", "process"),
        processes_timer_ignored => ("timer-ignored", "process"),
        processes_timer_limits => ("timer-limits", "process"),
        processes_timer_past_expiry => ("timer-past-expiry", "timer-past-expiry"),
        processes_timer_restore_ids => ("timer-restore-ids", "process"),
        processes_timer_thread => ("timer-thread", "process"),
        // Makes a fanotify group and a userfaultfd for the kernel's faults.
        processes_timer_waits_default => ("timer-waits-default", "timer-waits", root),
        // Makes a fanotify group and a userfaultfd for the kernel's faults.
        processes_timer_waits_plain => ("timer-waits-plain", "timer-waits", root),
        // Makes a fanotify group and a userfaultfd for the kernel's faults.
        processes_timer_waits_restart => ("timer-waits-restart", "timer-waits", root),
        processes_timerfd => ("timerfd", "process"),
        // TFD_IOC_SET_TICKS: the count a read gives.
        processes_timerfd_ticks => ("timerfd-ticks", "process"),
        // Links files as root and as a user, with their opener's credentials and others.
        processes_tmpfile => ("tmpfile", "tmpfile", root),
        // Mounts one directory read-only, which takes CAP_SYS_ADMIN, and asks as a user too.
        processes_tmpfile_places => ("tmpfile-places", "tmpfile-places", root),
        processes_tmpfs_huge => ("tmpfs-huge", "process"),
        processes_tmpfs_huge_placement => ("tmpfs-huge-placement", "process"),
        processes_tmpfs_limits => ("tmpfs-limits", "process"),
        processes_traced_rusage => ("traced-rusage", "process"),
        // Makes files of other users, and removes and renames them as two users.
        processes_trailing_slash => ("trailing-slash", "process", root),
        processes_tree_namespace => ("tree-namespace", "process"),
        processes_trees => ("trees", "process"),
        processes_tsc_off => ("tsc-off", "process"),
        processes_uname => ("uname", "process"),
        processes_unix_abstract => ("unix-abstract", "process"),
        processes_unix_datagram => ("unix-datagram", "process"),
        processes_unix_dgram_disconnect => ("unix-dgram-disconnect", "process"),
        processes_unix_dgram_sndbuf => ("unix-dgram-sndbuf", "process"),
        processes_unix_embryo_credentials => ("unix-embryo-credentials", "process"),
        processes_unix_inq => ("unix-inq", "process"),
        // Linux master looks at SO_INQ's length on every AF_UNIX socket
        // first, where 7.0 refuses it on a datagram or packet socket with
        // ENOPROTOOPT, and an accepted socket takes the listener's SO_INQ,
        // which 7.0 leaves off.
        processes_unix_inq_master => ("unix-inq-master", "process", latest),
        // Makes namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_unix_interfaces => ("unix-interfaces", "process", root),
        processes_unix_path => ("unix-path", "process"),
        processes_unix_peercred => ("unix-peercred", "process"),
        // unshare(CLONE_NEWPID) needs CAP_SYS_ADMIN.
        processes_unix_pid_namespace => ("unix-pid-namespace", "process", root),
        processes_unix_pidfd_no_room => ("unix-pidfd-no-room", "process"),
        processes_unix_pidfd_reaped => ("unix-pidfd-reaped", "process"),
        // SCM_CREDENTIALS that names a thread needs CAP_SYS_ADMIN.
        processes_unix_pidfd_thread => ("unix-pidfd-thread", "process", root),
        // Linux master takes SO_RIGHTS_NOTRUNC, which 7.0 refuses
        // (ENOPROTOOPT).
        processes_unix_rights_notrunc => ("unix-rights-notrunc", "process", latest),
        // Makes network namespaces, and becomes another user.
        processes_unix_socket_options => ("unix-socket-options", "unix-socket-options", root),
        processes_unix_socketpair => ("unix-socketpair", "process"),
        // Linux master keeps the thread that wrote or made a pair: 7.0 has no
        // SO_PASSPIDFD_THREAD, SCM_PIDFD_THREAD or SO_PEERPIDFD_THREAD.
        processes_unix_thread_pidfds => ("unix-thread-pidfds", "process", latest),
        // Changes what may change of files, and names them as root and as a user.
        processes_unnamed_names => ("unnamed-names", "unnamed-names", root),
        // Makes namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_unshare => ("unshare", "process", root),
        // Makes a network namespace as root.
        processes_urgent_byte_place => ("urgent-byte-place", "urgent-byte-place", root),
        processes_usage => ("usage", "process"),
        // Makes namespaces, and its checks depend on CAP_SYS_ADMIN.
        processes_user_namespaces => ("user-namespaces", "process", root),
        processes_userns_nondumpable_read => ("userns-nondumpable-read", "process"),
        processes_uts_sysctl => ("uts-sysctl", "process", root),
        processes_uts_sysctl_poll => ("uts-sysctl-poll", "process", root),
        processes_vdso_mappings => ("vdso-mappings", "process"),
        // Linux master's vDSO has the robust futex unlock functions, and its
        // kernel clears the pending operation of one a trap stopped after
        // its swap; 7.0 has neither.
        processes_vdso_robust_unlock => ("vdso-robust-unlock", "process", latest),
        processes_vector_flags => ("vector-flags", "process"),
        processes_vma_merges => ("vma-merges", "process"),
        // Linux master's `copy_vma` keeps what `MREMAP_DONTUNMAP` moves next
        // to the place it left apart from it (since its 838bb60dc215); 7.0
        // merges them.
        processes_vma_merges_dontunmap => ("vma-merges-dontunmap", "process", latest),
        processes_vma_names => ("vma-names", "process"),
        processes_vsyscall_entries => ("vsyscall-entries", "process"),
        processes_vsyscall_immutable => ("vsyscall-immutable", "sa-immutable"),
        // Linux master's `[vvar]` is of pages (`VM_MIXEDMAP`), a time
        // namespace's own page 0 among them; 7.0's is `VM_IO | VM_PFNMAP`.
        processes_vvar_time_namespace => ("vvar-time-namespace", "process", root, latest),
        processes_wait_state => ("wait-state", "process"),
        processes_waitid => ("waitid", "process"),
        // Mounts file systems, and opens files of root as root and as a user.
        processes_walk_permission => ("walk-permission", "walk-permission", root),
        processes_wnohang => ("wnohang", "process"),
        processes_x87 => ("x87", "process"),
        processes_x87_arithmetic => ("x87-arithmetic", "process"),
        processes_x87_decimal => ("x87-decimal", "x87"),
        processes_x87_exceptions => ("x87-exceptions", "x87"),
        processes_x87_state => ("x87-state", "x87"),
        processes_x87_transcendental => ("x87-transcendental", "x87"),
        // Drops capabilities as root.
        processes_xattr_privileges => ("xattr-privileges", "process", root),
        processes_yama => ("yama", "process"),
        processes_zombie_ns_links => ("zombie-ns-links", "process"),
        ptrace_arch_rseq => ("ptrace-arch-rseq", "ptrace-requests"),
        ptrace_attach => ("ptrace-attach", "ptrace"),
        ptrace_attach_stopped => ("ptrace-attach-stopped", "ptrace"),
        ptrace_clone => ("ptrace-clone", "ptrace-syscalls"),
        ptrace_copy_out => ("ptrace-copy-out", "ptrace-requests"),
        ptrace_detach => ("ptrace-detach", "ptrace"),
        ptrace_detach_sender => ("ptrace-detach-sender", "ptrace"),
        ptrace_events => ("ptrace-events", "ptrace-syscalls"),
        // Makes a set-user-ID program of root's.
        ptrace_exec_begins => ("ptrace-exec-begins", "ptrace-syscalls", root),
        // Makes a set-user-ID program of root's.
        ptrace_exec_owner => ("ptrace-exec-owner", "ptrace-syscalls", root),
        ptrace_exec_whose => ("ptrace-exec-whose", "ptrace-syscalls"),
        ptrace_exit_core => ("ptrace-exit-core", "ptrace-requests"),
        ptrace_forced_edges => ("ptrace-forced-edges", "single-step"),
        ptrace_forced_frame => ("ptrace-forced-frame", "single-step"),
        ptrace_held => ("ptrace-held", "ptrace-syscalls"),
        ptrace_hw_breakpoint => ("ptrace-hw-breakpoint", "single-step"),
        ptrace_hw_implicit => ("ptrace-hw-implicit", "single-step"),
        ptrace_init_signals => ("ptrace-init-signals", "ptrace-requests"),
        ptrace_interrupt => ("ptrace-interrupt", "ptrace-interrupt"),
        // How a SIGKILL ends a process with a thread in its tracer's stop is
        // Linux master's; the CI runner's kernel was not asked.
        ptrace_kill => ("ptrace-kill", "ptrace-kill", latest),
        // That one leaves a process whose last thread is in its exit stop is
        // Linux master's; the CI runner's kernel was not asked.
        ptrace_kill_exits => ("ptrace-kill-exits", "ptrace-kill", latest),
        // That one after a SIGTERM, or for a leader that exited, changes nothing
        // is Linux master's; the CI runner's kernel was not asked.
        ptrace_kill_late => ("ptrace-kill-late", "ptrace-kill", latest),
        ptrace_listen => ("ptrace-listen", "ptrace-requests"),
        ptrace_memory => ("ptrace-memory", "ptrace"),
        ptrace_regs => ("ptrace-regs", "ptrace"),
        ptrace_restart_codes => ("ptrace-restart-codes", "ptrace-requests"),
        ptrace_seccomp => ("ptrace-seccomp", "ptrace-requests"),
        // Reading a tracee's filters needs CAP_SYS_ADMIN.
        ptrace_seccomp_dump => ("ptrace-seccomp-dump", "ptrace-requests", root),
        ptrace_seize => ("ptrace-seize", "ptrace"),
        ptrace_selectors => ("ptrace-selectors", "ptrace-requests"),
        ptrace_sibling => ("ptrace-sibling", "ptrace"),
        ptrace_sigmask => ("ptrace-sigmask", "ptrace-requests"),
        ptrace_signals => ("ptrace-signals", "ptrace"),
        ptrace_singlestep => ("ptrace-singlestep", "single-step"),
        ptrace_strace => ("ptrace-strace", "ptrace-syscalls"),
        ptrace_suspend_seccomp => ("ptrace-suspend-seccomp", "ptrace-requests"),
        ptrace_syscall_signal => ("ptrace-syscall-signal", "ptrace-requests"),
        ptrace_syscall_signal_thread => ("ptrace-syscall-signal-thread", "ptrace-requests"),
        ptrace_sysemu => ("ptrace-sysemu", "ptrace-syscalls"),
        ptrace_thread => ("ptrace-thread", "ptrace"),
        ptrace_thread_exec => ("ptrace-thread-exec", "ptrace-syscalls"),
        ptrace_traceme => ("ptrace-traceme", "ptrace"),
        ptrace_tracer_exit => ("ptrace-tracer-exit", "ptrace"),
        ptrace_wait => ("ptrace-wait", "ptrace"),
        pty_async => ("pty-async", "pty"),
        pty_canonical => ("pty-canonical", "pty"),
        pty_dev_tty_open => ("pty-dev-tty-open", "pty"),
        pty_hangup => ("pty-hangup", "pty"),
        pty_open => ("pty-open", "pty"),
        pty_packet => ("pty-packet", "pty"),
        pty_proc_stat => ("pty-proc-stat", "pty"),
        // Root opens devpts's own ptmx, whose mode is 0.
        pty_ptmx_owner => ("pty-ptmx-owner", "pty", root),
        pty_raw => ("pty-raw", "pty"),
        pty_session => ("pty-session", "pty"),
        pty_signals => ("pty-signals", "pty"),
        pty_termio => ("pty-termio", "pty"),
        pty_termios => ("pty-termios", "pty"),
        // Needs root's capabilities.
        pty_vhangup => ("pty-vhangup", "pty", root),
        queue_copies => ("queue-copies", "queue-copies"),
        // Gives a queue another owner and makes an IPC namespace (CAP_CHOWN,
        // CAP_SYS_ADMIN).
        queue_events => ("queue-events", "queue-events", root),
        queue_reads => ("queue-reads", "queue-reads"),
        // Root gives a random device entropy (CAP_SYS_ADMIN).
        random_ioctls => ("random-ioctls", "random-ioctls", root),
        // It asks as root for what CAP_BPF and CAP_SYS_ADMIN give. Master looks
        // at the descriptor before a negative position (697f252a941c).
        read_write_order => ("read-write-order", "read-write-order", root, latest),
        // Mounts in a mount namespace of its own, which needs CAP_SYS_ADMIN.
        remount_in_use => ("remount-in-use", "remount-in-use", root),
        // Becomes another user, and makes a mount namespace.
        removed_working_directory => ("removed-working-directory", "removed-working-directory", root),
        // Mounts, and becomes another user.
        rename_dots => ("rename-dots", "rename-dots", root),
        // Mounts a tmpfs in a mount namespace of its own, and becomes another user.
        rename_link_order => ("rename-link-order", "rename-link-order", root),
        // Its root in a directory that is renamed is made by chroot.
        rename_spelled => ("rename-spelled", "rename-spelled", root),
        // Linux master keeps to the hop found through the device named (d25e7e9d8a6c);
        // makes a network namespace with a veth pair (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        route6_named_device => ("route6-named-device", "route6-named-device", root, latest),
        // Makes a network namespace with two veth pairs (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        route6_source_device => ("route6-source-device", "route6-source-device", root),
        // Makes network namespaces, and changes the routes there.
        route_mtu => ("route-mtu", "route-mtu", root),
        // Makes network namespaces, and changes the routes there.
        route_mtu6 => ("route-mtu6", "route-mtu6", root),
        // A sendfile with nothing to move, to each kind of pipe and file, with
        // what /proc/self/io counts of it.
        sendfile_none => ("sendfile-none", "sendfile-none"),
        sendfile_other_files => ("sendfile-other-files", "sendfile-other-files"),
        // A sendfile from files with no read to give, to each kind of pipe and
        // file; opens /proc/self/clear_refs to read (root).
        sendfile_special => ("sendfile-special", "sendfile-special", root),
        // Mounts a tmpfs in a mount namespace of its own (CAP_SYS_ADMIN).
        set_id_events => ("set-id-events", "set-id-events", root),
        // What F_SETFL leaves of the flags of files no open by a name makes;
        // its network namespace, a fanotify group and a BPF map need root.
        setfl_kinds => ("setfl-kinds", "setfl-kinds", root),
        // Enters namespaces by a pidfd (CAP_SYS_ADMIN).
        setns_pidfd_leader => ("setns-pidfd-leader", "setns-pidfd-leader", root),
        // Enters user namespaces other processes made (CAP_SYS_ADMIN).
        setns_pidfd_user => ("setns-pidfd-user", "setns-pidfd-user", root),
        setns_user_dumpable => ("setns-user-dumpable", "setns-user-dumpable", root),
        shared_memory_end => ("shared-memory-end", "shared-memory-end"),
        signalfd_calls => ("signalfd-calls", "signalfd"),
        signalfd_child => ("signalfd-child", "signalfd"),
        signalfd_edges => ("signalfd-edges", "signalfd"),
        signalfd_epoll => ("signalfd-epoll", "signalfd"),
        signalfd_fdinfo => ("signalfd-fdinfo", "signalfd"),
        signalfd_fork => ("signalfd-fork", "signalfd"),
        signalfd_interrupt => ("signalfd-interrupt", "signalfd"),
        signalfd_shared_locks => ("signalfd-shared-locks", "signalfd"),
        signalfd_threads => ("signalfd-threads", "signalfd"),
        // Becomes users of its own and makes user namespaces.
        sigpending_namespace => ("sigpending-namespace", "sigpending", root),
        // Becomes a user of its own, whose timers it counts.
        sigpending_process_timers => ("sigpending-process-timers", "sigpending", root),
        // Becomes users of its own, whose signals it counts.
        sigpending_signals => ("sigpending-signals", "sigpending", root),
        // Becomes a user of its own, whose timers it counts.
        sigpending_thread_timers => ("sigpending-thread-timers", "sigpending", root),
        // Becomes users of its own, whose timers it counts.
        sigpending_timers => ("sigpending-timers", "sigpending", root),
        sigreturn_bad_rsp => ("sigreturn-bad-rsp", "sigreturn-bad-rsp"),
        sigreturn_bad_state => ("sigreturn-bad-state", "sigreturn-bad-state"),
        sigreturn_kernel_rip => ("sigreturn-kernel-rip", "sigreturn-kernel-rip"),
        sigreturn_to_vsyscall => ("sigreturn-to-vsyscall", "sigreturn-to-vsyscall"),
        // Makes a network namespace for its internet sockets.
        socket_check_order => ("socket-check-order", "socket-check-order", root),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        socket_empty_fault => ("socket-empty-fault", "socket-empty-fault", root),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        socket_empty_ring => ("socket-empty-ring", "socket-empty-ring", root),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        socket_send_order => ("socket-send-order", "socket-send-order", root),
        stale_code => ("stale-code", "stale-code"),
        status_pending => ("status-pending", "status-pending"),
        // Sets a mount's attributes and listens to its own seccomp filter
        // (CAP_SYS_ADMIN).
        struct_tails => ("struct-tails", "struct-tails", root),
        // Mounts tmpfs, proc, sysfs and bpf (CAP_SYS_ADMIN).
        superblock_flags => ("superblock-flags", "superblock-flags", root),
        // Who may use a file of /proc/sys, and writes past RLIMIT_FSIZE; makes a
        // network namespace (CAP_SYS_ADMIN) for the files of /proc/sys/net.
        sysctl_access => ("sysctl-access", "sysctl-access", root),
        // Opens the CPUs' files to write, as root and as nobody.
        sysfs_cpus => ("sysfs-cpus", "sysfs-cpus", root),
        // Linux master lists the preferred and the housekeeping CPUs, and
        // reads an empty nohz_full where no CPU goes without a tick.
        sysfs_cpus_latest => ("sysfs-cpus-latest", "sysfs-cpus", latest),
        // Mounts sysfs, in new network and user namespaces too (CAP_SYS_ADMIN),
        // and changes the mode and owner of a directory in it.
        sysfs_mount => ("sysfs-mount", "sysfs-mount", root),
        // Linux master's FSMOUNT_NAMESPACE (0209e31659d6).
        sysfs_mount_latest => ("sysfs-mount-latest", "sysfs-mount", root, latest),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        tcp_ack_time => ("tcp-ack-time", "tcp-ack-time", root),
        // Linux master's idiag_timer 5, the delayed acknowledgement's (c698f5cc940d);
        // makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        tcp_ack_timer => ("tcp-ack-timer", "tcp-ack-timer", root, latest),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        tcp_notsent_lowat => ("tcp-notsent-lowat", "tcp-notsent-lowat", root),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        tcp_reset_unread => ("tcp-reset-unread", "tcp-reset-unread", root),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        tcp_send_pages => ("tcp-send-pages", "tcp-send-pages", root),
        // Writes net.ipv4.tcp_shrink_window in a network namespace of its own,
        // with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        tcp_shrink_window => ("tcp-shrink-window", "tcp-shrink-window", root),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        tcp_timers => ("tcp-timers", "tcp-timers", root),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        tcp_tx_timestamps => ("tcp-tx-timestamps", "tcp-tx-timestamps", root),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        tcp_window_scale => ("tcp-window-scale", "tcp-window-scale", root),
        trap_flag => ("trap-flag", "single-step"),
        trap_flag_rep => ("trap-flag-rep", "single-step"),
        trap_flag_signal => ("trap-flag-signal", "single-step"),
        trap_flag_syscall => ("trap-flag-syscall", "single-step"),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        udp_cork => ("udp-cork", "udp-cork", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        udp_disconnect => ("udp-disconnect", "udp-disconnect", root),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        udp_segment => ("udp-segment", "udp-segment", root),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        udp_send_pages => ("udp-send-pages", "udp-send-pages", root),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        udp_tx_timestamps => ("udp-tx-timestamps", "udp-tx-timestamps", root),
        // Mounts in a mount namespace of its own, which needs CAP_SYS_ADMIN.
        umount_links => ("umount-links", "umount-links", root),
        undone_action => ("undone-action", "undone-action"),
        unwritable_frame => ("unwritable-frame", "unwritable-frame"),
        uring_bind_listen => ("uring-bind-listen", "uring-files"),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        uring_cmd => ("uring-cmd", "uring-cmd", root),
        uring_drain => ("uring-drain", "uring-drain"),
        uring_einval => ("uring-einval", "uring-einval"),
        uring_eventfd => ("uring-eventfd", "uring-eventfd"),
        uring_eventfd_defer => ("uring-eventfd-defer", "uring-eventfd"),
        uring_futex => ("uring-futex", "uring-futex"),
        uring_install => ("uring-install", "uring-files"),
        uring_iowq => ("uring-iowq", "uring-iowq"),
        uring_large_entries => ("uring-large-entries", "uring-large"),
        // Only Linux master moves registered buffers with plain SEND and RECV, and names a zero-copy send's notification by addr3.
        uring_latest_fixed => ("uring-latest-fixed", "uring-latest", root, latest),
        // Only Linux master uses of provided buffers just the bytes a receive filled, and counts them once against its limit.
        uring_latest_provided => ("uring-latest-provided", "uring-latest", root, latest),
        // Only Linux master fails the link of a failed mkdir and fsync, and cancels a process's requests as it ends.
        uring_latest_rest => ("uring-latest-rest", "uring-latest", root, latest),
        uring_msg_data => ("uring-msg-data", "uring-msg"),
        uring_msg_fd => ("uring-msg-fd", "uring-msg"),
        uring_napi => ("uring-napi", "uring-napi"),
        uring_no_mmap => ("uring-no-mmap", "uring-no-mmap"),
        uring_pbuf_pin => ("uring-pbuf-pin", "uring-pbuf-pin"),
        // Hangs terminals up.
        uring_poll_keys => ("uring-poll-keys", "uring-poll-keys", root),
        uring_poll_steps => ("uring-poll-steps", "uring-poll-steps", root),
        uring_provided_zero => ("uring-provided-zero", "uring-latest", root),
        uring_pty => ("uring-pty", "uring-pty"),
        uring_query => ("uring-query", "uring-query"),
        // Only Linux master knows zero-copy receive's events and four subjects.
        uring_query_latest => ("uring-query-latest", "uring-rings-latest", latest),
        uring_read_multishot => ("uring-read-multishot", "uring-mshot"),
        uring_region => ("uring-region", "uring-region"),
        // Its child turns nobody, whose RLIMIT_MEMLOCK charges hold.
        uring_region_memlock => ("uring-region-memlock", "uring-region", root),
        uring_resize => ("uring-resize", "uring-resize"),
        // Some of CI's 7.0 kernels lack master's fixes to RESIZE_RINGS.
        uring_resize_latest => ("uring-resize-latest", "uring-rings-latest", latest),
        // Its child turns nobody, whose RLIMIT_MEMLOCK charges hold.
        uring_resize_memlock => ("uring-resize-memlock", "uring-resize", root),
        uring_rewind => ("uring-rewind", "uring-rewind"),
        uring_self_poll => ("uring-self-poll", "uring-self-poll"),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        uring_send_zc => ("uring-send-zc", "uring-zc", root),
        uring_thread_exit => ("uring-thread-exit", "uring-thread-exit"),
        // Only Linux master takes io_uring's absolute times on the time namespace's clocks; making the namespace needs CAP_SYS_ADMIN.
        uring_time_latest => ("uring-time-latest", "uring-time-latest", root, latest),
        uring_waitid => ("uring-waitid", "uring-waitid"),
        // Only Linux master zeros the rest of a 32-byte completion that is no request's, and refuses one to a ring of 16-byte ones.
        uring_wide_latest => ("uring-wide-latest", "uring-rings-latest", latest),
        uring_worker => ("uring-worker", "uring-worker"),
        uring_xattr => ("uring-xattr", "uring-files"),
        // Makes a network namespace with `lo` up (CAP_SYS_ADMIN, CAP_NET_ADMIN).
        uring_zc_fixed => ("uring-zc-fixed", "uring-zc-fixed", root),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_calls => ("userfaultfd-calls", "userfaultfd", root),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_events => ("userfaultfd-events", "userfaultfd", root),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_faults => ("userfaultfd-faults", "userfaultfd", root),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_fetch => ("userfaultfd-fetch", "userfaultfd-fetch", root),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_gup => ("userfaultfd-gup", "userfaultfd", root),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_held => ("userfaultfd-held", "userfaultfd", root),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_major => ("userfaultfd-major", "userfaultfd", root),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_minor => ("userfaultfd-minor", "userfaultfd", root),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_move => ("userfaultfd-move", "userfaultfd", root),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_poison => ("userfaultfd-poison", "userfaultfd", root),
        // userfaultfd's kernel faults need CAP_SYS_PTRACE. Master looks at the
        // range of a copy again once its source was waited for; 7.0 fills it.
        userfaultfd_replaced => ("userfaultfd-replaced", "userfaultfd-replaced", root, latest),
        // Only master has UFFDIO_REGISTER_MODE_RWP; its files take the kernel's faults too.
        userfaultfd_rwp => ("userfaultfd-rwp", "userfaultfd-rwp", root, latest),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_scan => ("userfaultfd-scan", "userfaultfd", root),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_scan_written => ("userfaultfd-scan-written", "userfaultfd", root),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_shared => ("userfaultfd-shared", "userfaultfd", root),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_shmem => ("userfaultfd-shmem", "userfaultfd", root),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_sigbus => ("userfaultfd-sigbus", "userfaultfd", root),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_signals => ("userfaultfd-signals", "userfaultfd", root),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_wp => ("userfaultfd-wp", "userfaultfd", root),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_wp_async => ("userfaultfd-wp-async", "userfaultfd", root),
        // Its files take the kernel's faults too (CAP_SYS_PTRACE).
        userfaultfd_wp_shmem => ("userfaultfd-wp-shmem", "userfaultfd", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_answers => ("veth-answers", "veth-answers", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_bindtodevice => ("veth-bindtodevice", "veth-bindtodevice", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_broadcast => ("veth-broadcast", "veth-broadcast", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_broadcast_source => ("veth-broadcast-source", "veth-broadcast-source", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_connect_together => ("veth-connect-together", "veth-icmp-hop", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_dev_mcast => ("veth-dev-mcast", "veth-dev-mcast", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_filter => ("veth-filter", "veth-filter", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_hash_policy => ("veth-hash-policy", "veth-hash-policy", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_hash_seed => ("veth-hash-seed", "veth-hash-seed", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_hoplimit => ("veth-hoplimit", "veth-icmp-hop", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_hoplimit6 => ("veth-hoplimit6", "veth-icmp6-hop", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_icmp6_hop => ("veth-icmp6-hop", "veth-icmp6-hop", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_icmp6_limit => ("veth-icmp6-limit", "veth-icmp6-hop", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_icmp_hop => ("veth-icmp-hop", "veth-icmp-hop", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_icmp_limit => ("veth-icmp-limit", "veth-icmp-hop", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_igmp_neighbours => ("veth-igmp-neighbours", "veth-igmp-neighbours", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_iif => ("veth-iif", "veth-iif", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv4 => ("veth-ipv4", "veth-ipv4", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv4_ecmp => ("veth-ipv4-ecmp", "veth-ipv4-ecmp", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv4_gateway => ("veth-ipv4-gateway", "veth-ipv4-gateway", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv4_hash => ("veth-ipv4-hash", "veth-ipv4-hash", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv4_via => ("veth-ipv4-via", "veth-ipv4-via", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv6 => ("veth-ipv6", "veth-ipv6", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv6_accept => ("veth-ipv6-accept", "veth-ipv6-accept", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv6_anycast => ("veth-ipv6-anycast", "veth-ipv6-anycast", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv6_anycast_route => ("veth-ipv6-anycast-route", "veth-ipv6-anycast", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv6_ecmp => ("veth-ipv6-ecmp", "veth-ipv6-ecmp", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv6_gateway => ("veth-ipv6-gateway", "veth-ipv6-gateway", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv6_kept => ("veth-ipv6-kept", "veth-ipv6-kept", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv6_local_route => ("veth-ipv6-local-route", "veth-ipv6-local-route", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv6_multicast => ("veth-ipv6-multicast", "veth-ipv6-multicast", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv6_oif => ("veth-ipv6-oif", "veth-ipv6-oif", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv6_own_neighbours => ("veth-ipv6-own-neighbours", "veth-ipv6-own-neighbours", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv6_scope => ("veth-ipv6-scope", "veth-ipv6-scope", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv6_solicited_routers => ("veth-ipv6-solicited-routers", "veth-ipv6-solicited-routers", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv6_source => ("veth-ipv6-source", "veth-ipv6-source", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_ipv6_traffic => ("veth-ipv6-traffic", "veth-ipv6-traffic", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_links => ("veth-links", "veth", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_made_up => ("veth-made-up", "veth-made-up", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_multicast => ("veth-multicast", "veth-multicast", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_neigh => ("veth-neigh", "veth-neigh", root),
        // Makes network namespaces with a veth pair.
        veth_over_mtu => ("veth-over-mtu", "veth-over-mtu", root),
        // Makes network namespaces with a veth pair.
        veth_over_mtu6 => ("veth-over-mtu6", "veth-over-mtu6", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_path_mtu => ("veth-path-mtu", "veth-path-mtu", root),
        // Only in master has a packet with the don't fragment bit an ID of 0 where it is a
        // connection's segment or SYN, or a connected socket's `IP_PMTUDISC_DO` or
        // `IP_PMTUDISC_PROBE` datagram.
        veth_path_mtu_ids => ("veth-path-mtu-ids", "veth-path-mtu", root, latest),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_pktinfo => ("veth-pktinfo", "veth-icmp-hop", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_recverr => ("veth-recverr", "veth-icmp-hop", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_syn_waits => ("veth-syn-waits", "veth-icmp-hop", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_tcp_path_lost => ("veth-tcp-path-lost", "veth-tcp-path-lost", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_traffic => ("veth-traffic", "veth-traffic", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_unicast_if => ("veth-unicast-if", "veth-unicast-if", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_unreachable => ("veth-unreachable", "veth-icmp-hop", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_unreachable6 => ("veth-unreachable6", "veth-icmp6-hop", root),
        // Makes network namespaces, and its checks depend on CAP_SYS_ADMIN.
        veth_use_neigh => ("veth-use-neigh", "veth-use-neigh", root),
        vfork_exec => ("vfork-exec", "process"),
        vfork_exit => ("vfork-exit", "process"),
        vfork_state => ("vfork-state", "process"),
        wait_any => ("wait-any", "process"),
        wait_clone => ("wait-clone", "wait-clone"),
        wait_fault => ("wait-fault", "process"),
        wait_faults_first => ("wait-faults-first", "wait-faults-first"),
        wait_interrupt => ("wait-interrupt", "process"),
        wait_restart => ("wait-restart", "process"),
        wait_specific => ("wait-specific", "process"),
        // Makes network and IPC namespaces of its own (CAP_SYS_ADMIN).
        waits_other_ends => ("waits-other-ends", "deadline-moves", root),
        // Mounts proc file systems and gives up root (CAP_SYS_ADMIN, CAP_SETUID).
        watch_permission => ("watch-permission", "watch-permission", root),
    );
}
