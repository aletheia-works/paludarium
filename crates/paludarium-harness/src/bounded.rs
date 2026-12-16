//! Runs a test again in a process of its own, with a time limit, and leaves
//! nothing of it running.
#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "it runs in tests only, which it fails"
)]

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Names, for the process [`bounded`] starts, the test it runs.
const CHILD: &str = "PALUDARIUM_BOUNDED_CHILD";
/// The file that process writes once the test's body returned.
const DONE: &str = "PALUDARIUM_BOUNDED_CHILD_DONE";

/// The time limit of most tests.
pub const LIMIT: Duration = Duration::from_secs(30);

/// Whether this process is one that [`bounded`] started. Its parent built the
/// guests, which other tests run beside it.
#[must_use]
pub fn in_child() -> bool {
    std::env::var_os(CHILD).is_some()
}

/// Runs `run`, the body of the test `name` (its full path in the test
/// binary), in a process of its own for at most `limit`, so that a hang, a
/// thread that never joins included, ends as a failure of this test.
///
/// That process leads a process group. Whether it fails or runs out of time,
/// the whole group is killed: a guest, or a child a guest forked, would
/// otherwise go on, and take processor time from every test after it.
///
/// It gets `--include-ignored`, so that a test started with `--ignored` is
/// not filtered out there, and writes a file after `run` returns: one that
/// ran no test cannot pass as a success.
///
/// # Panics
/// When the test fails, runs no test or is out of time.
pub fn bounded(name: &str, limit: Duration, run: impl FnOnce()) {
    if std::env::var(CHILD).as_deref() == Ok(name) {
        run();
        if let Some(done) = std::env::var_os(DONE) {
            std::fs::write(done, name).expect("write the done file");
        }
        return;
    }
    let directory = crate::workspace_root().join("target/bounded");
    std::fs::create_dir_all(&directory).expect("create target/bounded");
    let file = format!("{}-{}", name.replace("::", "."), std::process::id());
    let done = directory.join(file);
    let _ = std::fs::remove_file(&done);
    let mut command = Command::new(std::env::current_exe().expect("test executable"));
    command
        .args(["--exact", name, "--include-ignored", "--nocapture"])
        .env(CHILD, name)
        .env(DONE, &done)
        .stdin(Stdio::null());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut child = command.spawn().expect("start the isolated test");
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("poll the isolated test") {
            let ran = std::fs::read_to_string(&done).is_ok_and(|test| test == name);
            let _ = std::fs::remove_file(&done);
            if !status.success() {
                // Nothing is left of most groups, which `kill` says.
                kill_group(&child);
                panic!("isolated {name}: {status}");
            }
            assert!(ran, "isolated {name}: the child ran no test");
            return;
        }
        if start.elapsed() >= limit {
            let killed = kill_group(&child);
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(&done);
            assert!(killed, "{name}: cannot kill the process group out of time");
            panic!("{name}: out of its {} seconds", limit.as_secs());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Kills the process group `child` leads; whether there was one.
#[cfg(unix)]
fn kill_group(child: &Child) -> bool {
    Command::new("kill")
        .args(["-KILL", "--", &format!("-{}", child.id())])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Windows has no process groups; `child` itself is killed by the caller.
#[cfg(not(unix))]
fn kill_group(_child: &Child) -> bool {
    true
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::bounded;

    /// Where a probe writes the number of the process it leaves.
    const LEFT: &str = "PALUDARIUM_BOUNDED_PROBE_LEFT";

    /// Starts a process that starts another, and writes the number of the
    /// second, which outlives the first when only that is killed.
    fn leave_a_process() -> std::process::Child {
        let left = std::env::var_os(LEFT).expect("started by its test only");
        let script = r#"sleep 300 & echo $! > "$0.part"; mv "$0.part" "$0"; wait"#;
        let child = Command::new("sh")
            .args(["-c", script])
            .arg(&left)
            .spawn()
            .unwrap();
        while !PathBuf::from(&left).exists() {
            std::thread::sleep(Duration::from_millis(5));
        }
        child
    }

    #[test]
    #[ignore = "probe; started by nothing_is_left_after_the_time_limit"]
    fn probe_over_the_limit() {
        let name = "bounded::tests::probe_over_the_limit";
        bounded(name, Duration::from_secs(2), || {
            leave_a_process().wait().unwrap();
        });
    }

    #[test]
    #[ignore = "probe; started by nothing_is_left_after_a_failure"]
    fn probe_that_fails() {
        let name = "bounded::tests::probe_that_fails";
        bounded(name, Duration::from_secs(30), || {
            leave_a_process().kill().unwrap();
            panic!("as a guest's own time limit does");
        });
    }

    fn alive(pid: &str) -> bool {
        let probe = Command::new("kill")
            .args(["-0", pid])
            .stderr(Stdio::null())
            .status();
        probe.unwrap().success()
    }

    /// Runs `probe`, which fails, and checks that the process it left is gone.
    fn leaves_nothing(probe: &str) {
        let left = std::env::temp_dir().join(format!("{probe}-{}", std::process::id()));
        let _ = std::fs::remove_file(&left);
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("bounded::tests::{probe}"), "--ignored"])
            .env(LEFT, &left)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(output.code(), Some(101), "{probe} fails");
        let pid = std::fs::read_to_string(&left).unwrap();
        let pid = pid.trim();
        std::fs::remove_file(&left).unwrap();
        // Its new parent may take a moment to reap it.
        let start = Instant::now();
        while alive(pid) && start.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let left = alive(pid);
        if left {
            let _ = Command::new("kill").args(["-KILL", pid]).status();
        }
        assert!(!left, "{probe} left process {pid}");
    }

    #[test]
    fn nothing_is_left_after_the_time_limit() {
        leaves_nothing("probe_over_the_limit");
    }

    #[test]
    fn nothing_is_left_after_a_failure() {
        leaves_nothing("probe_that_fails");
    }
}
