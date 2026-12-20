//! Signals and time expectations are produced by x86-64 Linux on each test execution.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "support/signals_time_oracles.rs"]
mod oracles;
use paludarium_harness::bounded::{LIMIT, bounded, in_child};
use paludarium_harness::{compare, run_emulated, run_native, workspace_root};

fn build_signals_time() -> std::path::PathBuf {
    let out = workspace_root().join("target/guests/signals-time");
    if !in_child() {
        static BUILT: std::sync::OnceLock<()> = std::sync::OnceLock::new();
        BUILT.get_or_init(|| {
            assert!(
                std::process::Command::new("bash")
                    .arg(workspace_root().join("tests/guests/signals-time/build.sh"))
                    .arg(&out)
                    .status()
                    .expect("signals/time native build")
                    .success()
            );
        });
    }
    out
}
fn guest(group: &str, name: &'static str, case: usize) {
    let out = build_signals_time();
    bounded(name, LIMIT, || {
        let binary = format!("{group}-{case}");
        let path = out.join(&binary);
        let native = run_native(&path, &binary, &[]).expect("native signals/time memory");
        let (emulated, stop) =
            run_emulated(&path, &binary, &[]).expect("emulated signals/time memory");
        println!(
            "{name}: native={:?}/{:02x?}; emulated={:?}/{:02x?}; stop={stop:?}",
            native.status, native.stdout, emulated.status, emulated.stdout
        );
        compare(&native, &emulated).unwrap();
    });
}
macro_rules! cases { ($($name:ident => $case:literal),* $(,)?) => {$(
    #[test] fn $name(){guest("memory",stringify!($name),$case);}
)*}; }
cases!(
    memory_zero_length => 0,
    memory_shared_anonymous => 1,
    memory_fixed_invalid_non_destructive => 2,
    memory_noreplace_non_destructive => 3,
    memory_protect_holes => 4,
    memory_unmap_holes_fault => 5,
    memory_break => 6,
    memory_unaligned_hint => 7,
    memory_madvise_dontneed_free => 10,
    memory_madvise_errors => 11,
    memory_mremap => 12,
    memory_mremap_fixed_dontunmap => 13,
    memory_mremap_shared_msync => 14,
);

macro_rules! time_cases { ($($name:ident => $case:literal),* $(,)?) => {$(
    #[test] fn $name(){guest("time",stringify!($name),$case);}
)*}; }
time_cases!(
 time_monotonic => 0,
 time_realtime => 1,
 time_clock_invalid_pointer => 2,
 time_zero_sleep => 3,
 time_nanoseconds_and_pointer => 4,
 time_negative_sleep => 5,
 time_absolute_past => 6,
 time_absolute_invalid_pointer => 7,
);

macro_rules! signal_cases { ($($name:ident => $case:literal),* $(,)?) => {$(
    #[test] fn $name(){guest("signals",stringify!($name),$case);}
)*}; }
signal_cases!(
 signal_registration => 0,
 signal_self_handler => 1,
 signal_ignore => 2,
 signal_default => 3,
 signal_blocked_pending => 4,
 signal_altstack => 5,
 signal_nodefer_nested => 6,
 signal_reset_hand => 7,
 signal_segv_maperr_context => 8,
 signal_segv_accerr_context => 9,
 signal_ill_context => 10,
 signal_fpe_context => 11,
 signal_modified_return => 12,
 signal_malformed_return => 13,
 signal_abi_offsets => 14,
);

signal_cases!(signal_fpstate_alignment => 15,signal_timer_interrupt => 16,signal_timer_restart_sleep => 17);

cases!(memory_partial_protect_fault=>8,memory_offset_alignment=>9);
signal_cases!(signal_relocated_frame=>18,signal_huge_sleep_interrupt=>19);

signal_cases!(signal_execute_fault_context=>20,signal_none_fault_context=>21,signal_virgin_readonly_fault=>22);

/// The rows that set the host's realtime clock, which only the latest-kernel
/// virtual machine lets them do: ci/latest-kernel/run-suites.sh runs them
/// last and alone, with PALUDARIUM_CLOCK_SETS=1 and the root helper
/// ci/latest-kernel/clock-sets.sh, which moves the clock by an hour back or
/// forward as asked and puts it back. Nowhere else is the clock set, so
/// they are ignored on CI's runner and on a developer's machine.
mod clock_sets {
    use paludarium::{Config, ExitStatus, Session};
    use paludarium_harness::bounded::bounded;
    use paludarium_host::{ClockId, Host, NativeHost, RealtimeSets, WaitOutcome};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// The helper's directory, with its `request` and `done` FIFOs.
    const HELPER: &str = "/run/paludarium-clock";

    /// Has the helper move the clock `way` ("back" or "forward"), and
    /// waits until it has.
    fn set(way: &str) {
        std::fs::write(format!("{HELPER}/request"), format!("{way}\n")).unwrap();
        let mut answer = String::new();
        std::fs::File::open(format!("{HELPER}/done"))
            .unwrap()
            .read_to_string(&mut answer)
            .unwrap();
        assert_eq!(answer, "done\n", "clock-sets.sh refused {way}");
    }

    /// Runs the guest's requests: a "set" is made and answered, a "soon"
    /// made half a second later. The other lines are its output.
    fn drive(lines: impl Iterator<Item = String>, mut answer: impl FnMut()) -> Vec<String> {
        let mut output = Vec::new();
        for line in lines {
            if let Some(way) = line.strip_prefix("set ") {
                set(way);
                answer();
            } else if let Some(way) = line.strip_prefix("soon ") {
                std::thread::sleep(Duration::from_millis(500));
                set(way);
            } else {
                output.push(line);
            }
        }
        output
    }

    /// A host on the native clocks, whose standard input and output are the
    /// driver's.
    struct ClockHost {
        native: NativeHost,
        input: Mutex<Receiver<u8>>,
        output: Mutex<Sender<u8>>,
    }
    impl Host for ClockHost {
        fn read_stdin(&self, bytes: &mut [u8]) -> Result<usize, paludarium_types::Errno> {
            if bytes.is_empty() {
                return Ok(0);
            }
            match self.input.lock().unwrap().recv() {
                Ok(byte) => {
                    bytes[0] = byte;
                    Ok(1)
                }
                Err(_) => Ok(0),
            }
        }
        fn write_stdout(&self, bytes: &[u8]) -> Result<usize, paludarium_types::Errno> {
            let output = self.output.lock().unwrap();
            for &byte in bytes {
                let _ = output.send(byte);
            }
            Ok(bytes.len())
        }
        fn write_stderr(&self, bytes: &[u8]) -> Result<usize, paludarium_types::Errno> {
            std::io::stderr().write_all(bytes).unwrap();
            Ok(bytes.len())
        }
        fn random_bytes(&self, bytes: &mut [u8]) -> Result<(), paludarium_types::Error> {
            self.native.random_bytes(bytes)
        }
        fn clock(&self, clock: ClockId) -> Result<u64, paludarium_types::Errno> {
            self.native.clock(clock)
        }
        fn wait_until(
            &self,
            clock: ClockId,
            deadline: u64,
            aborted: &AtomicBool,
        ) -> Result<WaitOutcome, paludarium_types::Errno> {
            self.native.wait_until(clock, deadline, aborted)
        }
        fn realtime_sets(&self) -> Option<&RealtimeSets> {
            self.native.realtime_sets()
        }
    }

    fn case(name: &str, mode: &'static str) {
        assert_eq!(
            std::env::var("PALUDARIUM_CLOCK_SETS").as_deref(),
            Ok("1"),
            "{name} sets the host's realtime clock: only ci/latest-kernel/run-suites.sh runs it"
        );
        let program = super::build_signals_time().join("clock-sets");
        bounded(name, Duration::from_secs(120), || {
            let mut child = std::process::Command::new(&program)
                .arg(mode)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdin = child.stdin.take().unwrap();
            let stdout = BufReader::new(child.stdout.take().unwrap());
            let native = drive(stdout.lines().map(Result::unwrap), || {
                stdin.write_all(b"\n").unwrap();
            });
            let native_status = child.wait().unwrap().code();

            let (to_guest, input) = channel();
            let (output, from_guest) = channel();
            let host = Arc::new(ClockHost {
                native: NativeHost::new(),
                input: Mutex::new(input),
                output: Mutex::new(output),
            });
            let bytes = std::fs::read(&program).unwrap();
            let config = Config::new(
                "/clock-sets",
                vec![b"clock-sets".to_vec(), mode.as_bytes().to_vec()],
            )
            .with_file("/clock-sets", bytes);
            let session = Session::new(config, host).unwrap();
            let guest = std::thread::spawn(move || session.run());
            let lines = std::iter::from_fn(|| {
                let mut line = Vec::new();
                loop {
                    match from_guest.recv() {
                        Ok(b'\n') => return Some(String::from_utf8(line).unwrap()),
                        Ok(byte) => line.push(byte),
                        Err(_) => {
                            return (!line.is_empty()).then(|| String::from_utf8(line).unwrap());
                        }
                    }
                }
            });
            let emulated = drive(lines, || to_guest.send(b'\n').unwrap());
            let emulated_status = match guest.join().unwrap() {
                Ok(ExitStatus::Exited(code)) => Some(code),
                other => panic!("{name}: emulated run ended with {other:?}"),
            };
            println!(
                "{name}: native {native_status:?} {native:#?}\nemulated {emulated_status:?} {emulated:#?}"
            );
            assert_eq!(
                (emulated_status, emulated),
                (native_status, native),
                "{name}: emulated, native"
            );
        });
    }

    #[test]
    #[ignore = "sets the host's realtime clock: run only by ci/latest-kernel/run-suites.sh"]
    fn clock_sets_sleeps() {
        case("clock_sets::clock_sets_sleeps", "sleeps");
    }
    #[test]
    #[ignore = "sets the host's realtime clock: run only by ci/latest-kernel/run-suites.sh"]
    fn clock_sets_timers() {
        case("clock_sets::clock_sets_timers", "timers");
    }
}
