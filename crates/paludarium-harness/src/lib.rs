//! Differential test harness for paludarium (not published).
//!
//! A guest program is run natively on x86-64 Linux and under the emulator;
//! standard output, standard error and the exit status must match byte for
//! byte. The expected result is always produced by the native run at test
//! time, never stored.
//! Each run has a 30-second limit.
//!
//! This crate is test tooling: unlike the emulator crates it uses
//! `std::process`, `std::thread` and `std::time` directly.
#![forbid(unsafe_code)]

pub mod bounded;
pub mod coverage;

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use paludarium::testing::RecordingHost;
use paludarium::{Config, ExitReason, ExitStatus, Session};

/// Time limit of one run.
pub const TIMEOUT: Duration = Duration::from_secs(30);

/// Which toolchain builds a guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestSource {
    CMusl,
    RustMusl,
}

/// One differential test. The core tests compare
/// stdout, stderr and the exit status for every case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffTestCase {
    pub name: &'static str,
    /// File name of the guest binary in the guest directory.
    pub binary: &'static str,
    pub source: GuestSource,
    pub arguments: Vec<String>,
}

/// What a run produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: ExitStatus,
    pub elapsed: Duration,
}

/// The repository root (two levels above this crate).
#[must_use]
pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// Where guest binaries are built: `$PALUDARIUM_GUEST_DIR` or
/// `target/guests` under the workspace.
#[must_use]
pub fn guest_dir() -> PathBuf {
    std::env::var_os("PALUDARIUM_GUEST_DIR").map_or_else(
        || workspace_root().join("target").join("guests"),
        PathBuf::from,
    )
}

/// Builds the guests once per test process with `tests/guests/build.sh` and
/// returns the guest directory.
pub fn ensure_guests_built() -> Result<PathBuf, String> {
    static BUILT: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    BUILT
        .get_or_init(|| {
            let dir = guest_dir();
            let script = workspace_root()
                .join("tests")
                .join("guests")
                .join("build.sh");
            let status = Command::new("bash")
                .arg(&script)
                .arg(&dir)
                .status()
                .map_err(|e| format!("cannot run {}: {e}", script.display()))?;
            if status.success() {
                Ok(dir)
            } else {
                Err(format!("{} failed: {status}", script.display()))
            }
        })
        .clone()
}

fn drain(mut source: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        // A read error only truncates the captured output, which then fails
        // the comparison visibly.
        let _ = source.read_to_end(&mut buf);
        buf
    })
}

#[cfg(unix)]
fn native_status(status: std::process::ExitStatus) -> Result<ExitStatus, String> {
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(code), _) => Ok(ExitStatus::Exited(code)),
        (None, Some(signal)) => Ok(ExitStatus::Signaled(signal)),
        _ => Err(format!("unexpected native status {status}")),
    }
}

#[cfg(not(unix))]
fn native_status(status: std::process::ExitStatus) -> Result<ExitStatus, String> {
    status
        .code()
        .map(ExitStatus::Exited)
        .ok_or_else(|| format!("unexpected native status {status}"))
}

/// How long to wait, `uptime` after the machine's start, so that no network
/// namespace a case makes sends its first ICMP error where Linux sends none,
/// as `/proc/net/snmp`'s `OutRateLimitGlobal` tells. A namespace gets what it
/// may send by the time since its limiter ran last, which is 0 at first, and
/// Linux's tick count comes to 0 as it wraps, 300 seconds after the start:
/// 300.39 to 300.46 seconds by this clock, on two machines. The latest first
/// error of all the cases comes 15 seconds after its case's start.
#[cfg(any(test, target_os = "linux"))]
fn until_icmp_errors_go(uptime: Duration) -> Duration {
    let (from, to) = (Duration::from_secs(280), Duration::from_secs(302));
    if uptime < from {
        return Duration::ZERO;
    }
    to.saturating_sub(uptime)
}

/// Waits, up to 22 seconds, where a case started now could have Linux send no
/// first ICMP error in a network namespace of its own. To be called outside
/// of the case's time limit.
///
/// # Panics
/// When `/proc/uptime` does not tell the time since the machine's start.
#[cfg(target_os = "linux")]
#[allow(clippy::panic, reason = "it runs in tests only, which it fails")]
pub fn wait_for_icmp_errors() {
    let text = std::fs::read_to_string("/proc/uptime").unwrap_or_default();
    let uptime = text.split_whitespace().next().map(str::parse);
    let Some(Ok(uptime)) = uptime else {
        panic!("no time since the machine's start in /proc/uptime: {text:?}");
    };
    std::thread::sleep(until_icmp_errors_go(Duration::from_secs_f64(uptime)));
}

/// Runs `program` directly on the host with `argv0` and `args`.
pub fn run_native(program: &Path, argv0: &str, args: &[String]) -> Result<Outcome, String> {
    run_native_within(program, argv0, args, TIMEOUT)
}

/// [`run_native`] with a time limit of `limit` instead of [`TIMEOUT`], for
/// a case that waits out a timer of Linux's own.
pub fn run_native_within(
    program: &Path,
    argv0: &str,
    args: &[String],
    limit: Duration,
) -> Result<Outcome, String> {
    let started = Instant::now();
    let mut command = Command::new(program);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.arg0(argv0);
    }
    #[cfg(not(unix))]
    let _ = argv0;
    let mut child = command
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", program.display()))?;
    let stdout = drain(child.stdout.take().ok_or("no stdout pipe")?);
    let stderr = drain(child.stderr.take().ok_or("no stderr pipe")?);
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        if started.elapsed() > limit {
            let _ = child.kill();
            return Err(format!("native run of {} timed out", program.display()));
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    Ok(Outcome {
        stdout: stdout.join().map_err(|_| "stdout reader panicked")?,
        stderr: stderr.join().map_err(|_| "stderr reader panicked")?,
        status: native_status(status)?,
        elapsed: started.elapsed(),
    })
}

/// `session` with the native JIT when `PALUDARIUM_TEST_JIT=N` asks for it,
/// compiling the blocks run N times (1: every block, its first instruction
/// the first time it runs and all of it from the second) while the thread
/// that runs them waits, so that a block runs compiled from the entry that
/// reaches N, for `mise run test:diff:jit`. A test that makes a session of
/// its own passes it through this too, with its `host`, whose virtual clock
/// then waits for that compiling ([`RecordingHost::hold_jumps`]).
pub fn with_test_jit(session: Session, host: &RecordingHost) -> Result<Session, String> {
    match std::env::var("PALUDARIUM_TEST_JIT")
        .ok()
        .and_then(|n| n.parse::<u16>().ok())
    {
        Some(threshold) => {
            let (compiler, waits) = paludarium_jit_native::waiting_compiler(threshold)
                .ok_or("PALUDARIUM_TEST_JIT: this host has no JIT")?;
            host.hold_jumps(Arc::new(move || waits.counts()));
            Ok(session.with_compiler(compiler))
        }
        None => Ok(session),
    }
}

/// Runs `program` under paludarium, placed at `/<file name>` like the
/// command does. Returns the outcome and the stop that ended the
/// guest when it died of an exception (for diagnostics).
pub fn run_emulated(
    program: &Path,
    argv0: &str,
    args: &[String],
) -> Result<(Outcome, Option<ExitReason>), String> {
    let content =
        std::fs::read(program).map_err(|e| format!("cannot read {}: {e}", program.display()))?;
    let name = program
        .file_name()
        .ok_or("program has no file name")?
        .to_string_lossy()
        .into_owned();
    let guest_path = format!("/{name}");
    let mut argv = vec![argv0.as_bytes().to_vec()];
    argv.extend(args.iter().map(|a| a.as_bytes().to_vec()));
    let config = Config::new(guest_path.clone(), argv).with_file(guest_path, content);
    let host = Arc::new(RecordingHost::new());
    let session = with_test_jit(
        Session::new(config, host.clone()).map_err(|e| e.to_string())?,
        &host,
    )?;
    let session = Arc::new(session);
    let started = Instant::now();
    let runner = {
        let session = Arc::clone(&session);
        std::thread::spawn(move || session.run())
    };
    while !runner.is_finished() {
        if started.elapsed() > TIMEOUT {
            session.kill();
            let _ = runner.join();
            return Err(format!("emulated run of {} timed out", program.display()));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let status = runner
        .join()
        .map_err(|_| "emulator thread panicked".to_string())?
        .map_err(|e| format!("emulator error: {e}"))?;
    Ok((
        Outcome {
            stdout: host.stdout(),
            stderr: host.stderr(),
            status,
            elapsed: started.elapsed(),
        },
        session.termination_detail(),
    ))
}

/// The differing rows [`differences`] shows, and the characters of each.
const ROWS: usize = 40;
const WIDTH: usize = 240;

/// Where two outputs first differ, and their differing lines, each from both
/// sides where both have it: at most `ROWS`, then how many more there are.
fn differences(native: &[u8], emulated: &[u8]) -> String {
    let at = native
        .iter()
        .zip(emulated)
        .position(|(x, y)| x != y)
        .unwrap_or(native.len().min(emulated.len()));
    let mut text = format!(
        "first difference at byte {at} (native {} bytes, emulated {} bytes)",
        native.len(),
        emulated.len(),
    );
    let lines = |bytes: &[u8]| -> Vec<String> {
        String::from_utf8_lossy(bytes)
            .split_inclusive('\n')
            .map(str::to_owned)
            .collect()
    };
    let (native, emulated) = (lines(native), lines(emulated));
    let rows = differing_rows(&native, &emulated);
    for &(of_native, of_emulated) in rows.iter().take(ROWS) {
        let native = of_native.map(|row| native[row].as_str());
        let emulated = of_emulated.map(|row| emulated[row].as_str());
        // Two long lines may differ only past what is shown: start near there.
        let skip = match (native, emulated) {
            (Some(a), Some(b)) => a.chars().zip(b.chars()).take_while(|(x, y)| x == y).count(),
            _ => 0,
        };
        let skip = if skip > WIDTH / 2 {
            skip - WIDTH / 4
        } else {
            0
        };
        for (side, line) in [("native:  ", native), ("emulated:", emulated)] {
            let line = line.unwrap_or("(no such line)");
            let body = line.strip_suffix('\n').unwrap_or(line);
            let shown: String = body.chars().skip(skip).take(WIDTH).collect();
            let before = if skip > 0 { "..." } else { "" };
            let after = if body.chars().count() > skip + WIDTH {
                "..."
            } else {
                ""
            };
            text.push_str(&format!("\n  {side} {before}{shown}{after}"));
        }
    }
    if rows.len() > ROWS {
        text.push_str(&format!("\n  ({} more rows differ)", rows.len() - ROWS));
    }
    text
}

/// The rows in which `a` and `b` differ, as the index of each side's line: a
/// line only one of them has does not make every later line differ.
fn differing_rows(a: &[String], b: &[String]) -> Vec<(Option<usize>, Option<usize>)> {
    /// The lines looked ahead for the place where both go on alike.
    const AHEAD: usize = 200;
    let (mut i, mut j) = (0, 0);
    let mut rows = Vec::new();
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            (i, j) = (i + 1, j + 1);
            continue;
        }
        // The nearest such place; of two as near, one that skips as many lines
        // on both sides.
        let near = (1..=AHEAD).find_map(|total| {
            (0..=total)
                .filter(|&x| i + x < a.len() && j + (total - x) < b.len())
                .filter(|&x| a[i + x] == b[j + (total - x)])
                .min_by_key(|&x| (2 * x).abs_diff(total))
                .map(|x| (x, total - x))
        });
        let (x, y) = near.unwrap_or((a.len() - i, b.len() - j));
        for row in 0..x.max(y) {
            rows.push(((row < x).then_some(i + row), (row < y).then_some(j + row)));
        }
        (i, j) = (i + x, j + y);
    }
    rows
}

/// Compares two outcomes byte for byte; the error describes the
/// mismatches.
pub fn compare(native: &Outcome, emulated: &Outcome) -> Result<(), String> {
    let mut problems = Vec::new();
    if native.stdout != emulated.stdout {
        problems.push(format!(
            "stdout differs: {}",
            differences(&native.stdout, &emulated.stdout)
        ));
    }
    if native.stderr != emulated.stderr {
        problems.push(format!(
            "stderr differs: {}",
            differences(&native.stderr, &emulated.stderr)
        ));
    }
    if native.status != emulated.status {
        problems.push(format!(
            "exit status differs: native {:?}, emulated {:?}",
            native.status, emulated.status
        ));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n"))
    }
}

/// Runs one case natively and emulated and compares the results.
/// Returns (native, emulated) on success for timing records.
pub fn run_case(case: &DiffTestCase) -> Result<(Outcome, Outcome), String> {
    let dir = ensure_guests_built()?;
    let program = dir.join(case.binary);
    let native = run_native(&program, case.binary, &case.arguments)?;
    let (emulated, stop) = run_emulated(&program, case.binary, &case.arguments)?;
    compare(&native, &emulated)
        .map_err(|e| format!("{}: {e}\n  emulator stop: {stop:?}", case.name))?;
    Ok((native, emulated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cases_keep_clear_of_the_tick_counts_wrap() {
        for (uptime, wait) in [(0, 0), (279, 0), (280, 22), (300, 2), (302, 0), (400, 0)] {
            assert_eq!(
                until_icmp_errors_go(Duration::from_secs(uptime)),
                Duration::from_secs(wait),
                "{uptime}"
            );
        }
    }

    fn outcome(stdout: &[u8], status: ExitStatus) -> Outcome {
        Outcome {
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
            status,
            elapsed: Duration::ZERO,
        }
    }

    #[test]
    fn identical_outcomes_compare_equal_regardless_of_time() {
        let a = outcome(b"hello\n", ExitStatus::Exited(0));
        let mut b = a.clone();
        b.elapsed = Duration::from_secs(3);
        assert_eq!(compare(&a, &b), Ok(()));
    }

    #[test]
    fn differences_are_reported_with_the_line() {
        let a = outcome(b"one\ntwo\n", ExitStatus::Exited(0));
        let b = outcome(b"one\ntwX\n", ExitStatus::Signaled(11));
        let err = compare(&a, &b).unwrap_err();
        assert!(err.contains("first difference at byte 6"), "{err}");
        assert!(err.contains("native:   two"), "{err}");
        assert!(err.contains("emulated: twX"), "{err}");
        assert!(err.contains("exit status differs"), "{err}");
    }

    #[test]
    fn every_differing_row_is_reported() {
        let error = |a: &str, b: &str| {
            let (a, b) = (a.as_bytes(), b.as_bytes());
            let ended = ExitStatus::Exited(0);
            compare(&outcome(a, ended), &outcome(b, ended)).unwrap_err()
        };
        // Lines both have are left out, and one that only a side has does not
        // make the lines after it differ.
        let err = error(
            "one\ntwo\nthree\nfour\nfive\n",
            "one\n2\nthree\nmore\nfour\n5\n",
        );
        assert_eq!(
            err.lines().skip(1).collect::<Vec<_>>(),
            [
                "  native:   two",
                "  emulated: 2",
                "  native:   (no such line)",
                "  emulated: more",
                "  native:   five",
                "  emulated: 5",
            ],
            "{err}"
        );
        // Too many rows are counted.
        let numbers = |step: usize| -> String {
            (0..ROWS + 7)
                .map(|n| format!("{}\n", n * 2 + step))
                .collect()
        };
        let err = error(&numbers(0), &numbers(1));
        assert_eq!(err.matches("  native:   ").count(), ROWS, "{err}");
        assert!(err.ends_with("\n  (7 more rows differ)"), "{err}");
        // A long line is shown where it differs.
        let long = "x".repeat(5000);
        let err = error(&format!("{long}yes{long}\n"), &format!("{long}no{long}\n"));
        assert!(err.contains("xyesx") && err.contains("xnox"), "{err}");
        assert!(err.len() < 4 * WIDTH, "{err}");
    }

    #[test]
    fn length_differences_are_detected() {
        let a = outcome(b"abc", ExitStatus::Exited(0));
        let b = outcome(b"ab", ExitStatus::Exited(0));
        assert!(
            compare(&a, &b)
                .unwrap_err()
                .contains("native 3 bytes, emulated 2 bytes")
        );
    }

    #[test]
    fn emulated_run_of_a_code_built_guest() {
        let dir = std::env::temp_dir().join(format!("paludarium-harness-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("exit9");
        // mov edi, 9; mov eax, 231; syscall
        let code = [0xbf, 9, 0, 0, 0, 0xb8, 231, 0, 0, 0, 0x0f, 0x05];
        std::fs::write(&path, paludarium::testing::tiny_exec(&code, b"")).unwrap();
        let (out, stop) = run_emulated(&path, "exit9", &[]).unwrap();
        assert_eq!(out.status, ExitStatus::Exited(9));
        assert_eq!(stop, None);
        assert!(run_emulated(&dir.join("missing"), "x", &[]).is_err());
    }
}
