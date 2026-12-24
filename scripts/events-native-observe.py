"""Events native-first/differential runner with independent process-group watchdogs."""

import argparse
import contextlib
import hashlib
import json
import os
import platform
import signal
import struct
import subprocess
from pathlib import Path

# `PALUDARIUM_TEST_JIT=N` (`mise run test:diff:jit`) runs the emulator with
# its native JIT (`--jit=N`), which the command compiles in the background,
# while the harness compiles on the running thread. Without it the
# interpreter runs every case (`--no-jit`), as it does in the harness.
JIT = [f"--jit={n}"] if (n := os.environ.get("PALUDARIUM_TEST_JIT", "")).isdigit() else ["--no-jit"]


# How many numbered guests `tests/guests/events/build.sh` builds.
CASES = 109
# Cases whose stdout is a pipe with no reader left, natively and emulated.
CLOSED_STDOUT = (82, 83)
# Cases with TCP or UDP sockets of the loopback, which the emulator refuses
# unless it is told to allow it.
LOOPBACK = (97, 99, 100, 102, 103, 105, 106, 107)


def run(command, prefix, timeout=30, closed_stdout=False):
    if closed_stdout:
        read, write = os.pipe()
        os.close(read)
    child = subprocess.Popen(
        command,
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=write if closed_stdout else subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if closed_stdout:
        os.close(write)
    timed_out = False
    try:
        stdout, stderr = child.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(child.pid, signal.SIGKILL)
        stdout, stderr = child.communicate()
    stdout = stdout or b""
    # Reap every member of this group, even when the leader exited first.
    with contextlib.suppress(ProcessLookupError):
        os.killpg(child.pid, signal.SIGKILL)
    prefix.with_suffix(".stdout").write_bytes(stdout)
    prefix.with_suffix(".stderr").write_bytes(stderr)
    result = dict(
        exit=child.returncode, timeout=timed_out, stdout=stdout.hex(), stderr=stderr.hex()
    )
    prefix.with_suffix(".json").write_text(json.dumps(result, indent=2) + "\n")
    if timed_out:
        raise RuntimeError(f"{command}: 30-second process-group watchdog expired")
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--guests", type=Path, default=Path("target/guests/events"))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--emulator", type=Path)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--case", choices=[str(n) for n in range(CASES)] + ["timer", "unix"])
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise RuntimeError("Native expectations require an x86-64 Linux runner")
    args.out.mkdir(parents=True, exist_ok=True)
    results = []
    cases = (
        [args.case]
        if args.case is not None
        else ([0] if args.smoke else [*list(range(CASES)), "timer", "unix"])
    )
    for case in cases:
        case = int(case) if str(case).isdigit() else case
        guest = args.guests / (f"event-{case}" if isinstance(case, int) else f"events-{case}")
        closed = case in CLOSED_STDOUT
        native = run([str(guest.resolve())], args.out / f"native-{case}", closed_stdout=closed)
        signal_exit = {60: -9, 83: -13, 85: -13}.get(case, 0)
        if native["exit"] != signal_exit or (native["stderr"] and case != 82):
            raise RuntimeError(f"Unexpected native case {case}: {native}")
        result = dict(
            case=case, binary_sha256=hashlib.sha256(guest.read_bytes()).hexdigest(), native=native
        )
        if args.emulator:
            network = ["--allow-net", "127.0.0.1"] if case in LOOPBACK else []
            emulated = run(
                [str(args.emulator.resolve()), *JIT, *network, str(guest.resolve())],
                args.out / f"emulated-{case}",
                closed_stdout=closed,
            )
            result["emulated"] = emulated
            if case in (52, 53, 54):
                expected = dict(
                    exit=0,
                    timeout=False,
                    stdout=struct.pack("<qqqq", -97, 0, 0, 0).hex(),
                    stderr="",
                )
                if emulated != expected:
                    raise RuntimeError(f"Network policy case {case}: {emulated}")
                result["policy_exception"] = "AF_INET/AF_INET6 unavailable: EAFNOSUPPORT"
            elif case in (60, 83, 85):
                expected = dict(native, exit=128 - signal_exit)
                if emulated != expected:
                    raise RuntimeError(f"Signal CLI exit mapping case {case}: {emulated}")
                result["normalization"] = f"native {signal_exit} => CLI 128+{-signal_exit}"
            elif native != emulated:
                raise RuntimeError(f"Differential mismatch case {case}: {result}")
        results.append(result)
        data = bytes.fromhex(native["stderr" if closed else "stdout"])
        words = (
            struct.unpack("<" + "q" * (len(data) // 8), data) if len(data) % 8 == 0 else data.hex()
        )
        print(f"case {case}: exit={native['exit']} words={words}", flush=True)
    (args.out / "manifest.json").write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
