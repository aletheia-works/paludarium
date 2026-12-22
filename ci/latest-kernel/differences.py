"""Compares the differential suites' results on the latest kernel with the known differences.

    differences.py <results directory> <known-differences.txt>
    differences.py --self-test

The results are what run-suites.sh left: for each suite, logs/<suite>.cases and
logs/<suite>.log. It fails for a case that fails and is not listed, for a listed
case that passes, is ignored or does not exist, for a suite that did not end and
when the virtual machine did not start them. Of each new difference it prints
what the harness said of it, the lines that differ. It also says, without failing, when
the kernel's version is not the one the emulator reports.
"""

import json
import re
import sys
import tempfile
from pathlib import Path

RESULT = re.compile(
    r"^test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored; \d+ measured; (\d+) filtered out",
    re.M,
)

REPORTED = Path(__file__).parents[2] / "crates/paludarium-types/src/lib.rs"

# The suites run-suites.sh runs as a filtered part of a test binary, whose
# other cases end as filtered out: diff_signals_time's clock_sets, which set
# the clock and so run last and alone.
FILTERED = {"clock_sets"}


def drift(tag, source):
    """What to say when the emulator does not report the tag's version, or None."""
    reported = re.findall(r"^linux_version!\((\d+), (\d+), \d+\);$", source, re.M)
    if len(reported) != 1:
        raise ValueError("no single linux_version! line to read the reported version from")
    tagged = re.match(r"v(\d+)\.(\d+)", tag).groups()
    if reported[0] == tagged:
        return None
    return (
        f"The emulator reports Linux {'.'.join(reported[0])}, and this kernel is {tag}: see"
        ' "The kernel version a program sees" in docs/design/decisions.md.'
    )


def known(text):
    """The listed cases: {(suite, case): reason}."""
    cases = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split(maxsplit=2)
        if len(fields) != 3:
            raise ValueError(f"line {number}: not a suite, a case and a reason: {line}")
        if tuple(fields[:2]) in cases:
            raise ValueError(f"line {number}: {fields[0]} {fields[1]} is listed twice")
        cases[tuple(fields[:2])] = fields[2]
    if list(cases) != sorted(cases):
        raise ValueError("the cases are not sorted by suite and name")
    return cases


def outcome(cases, log, filtered=False):
    """A suite's failed and ignored cases, or why its log does not say. Only
    a suite run `filtered` may end with cases filtered out."""
    ends = list(RESULT.finditer(log))
    if not ends or (int(ends[-1][4]) != 0 and not filtered):
        return None, None, "the suite did not end"
    passed, failed, ignored = (int(ends[-1][i]) for i in (1, 2, 3))
    if passed + failed + ignored != len(cases):
        return None, None, f"{passed + failed + ignored} cases ended, of {len(cases)}"
    names = set()
    if failed:
        listed = log[: ends[-1].start()].rpartition("\nfailures:\n")[2]
        names = {line.strip() for line in listed.splitlines() if line.startswith("    ")}
    skipped = set(re.findall(r"^test (\S+) \.\.\. ignored", log, re.M))
    if len(names) != failed or not names <= cases or len(skipped) != ignored:
        return None, None, "the log does not name every failed and ignored case"
    return names, skipped, None


def said(case, log, most=20, width=300):
    """What `case` said as it failed, each time: its panics' lines, up to the
    note on backtraces, at most `most` of them, each cut to `width`."""
    lines, inside = [], False
    for line in log.replace("\0", "").splitlines():
        if re.match(rf"thread '{re.escape(case)}' .*panicked at ", line):
            inside = True
        elif line.startswith(("note: run with", "test ", "failures:", "thread '")):
            inside = False
        if inside and line.strip():
            lines.append(line[:width])
    more = len(lines) - most
    return lines[:most] + ([f"({more} more lines)"] if more > 0 else [])


def judge(suites, listed):
    """The problems, and how many cases ran and failed."""
    problems, ran, failures = [], 0, 0
    for suite, (cases, log) in sorted(suites.items()):
        failed, ignored, broken = outcome(cases, log, suite in FILTERED)
        if broken:
            problems.append(f"{suite}: {broken}")
            continue
        ran += len(cases) - len(ignored)
        failures += len(failed)
        expected = {case for name, case in listed if name == suite}
        for case in sorted(failed - expected):
            shown = "".join(f"\n      {line}" for line in said(case, log))
            problems.append(f"{suite} {case}: a new difference, not in the list" + shown)
        for case in sorted(expected - failed):
            if case not in cases:
                problems.append(f"{suite} {case}: listed, but there is no such case")
            elif case in ignored:
                problems.append(f"{suite} {case}: listed, but it did not run")
            else:
                problems.append(f"{suite} {case}: no longer differs; remove it from the list")
    for suite in sorted({name for name, _ in listed} - set(suites)):
        problems.append(f"{suite}: listed, but there is no such suite")
    return problems, ran, failures


def self_test():
    def log(*failed, passed=1, ignored=0, filtered=0):
        lines = ["noise", "test c ... ignored"] if ignored else ["noise"]
        if failed:
            # A case of diff_processes runs in a process of its own, which prints a result too.
            lines += ["failures:", "    x", "", "test result: FAILED. 0 passed; 1 failed; "]
            lines[-1] += "0 ignored; 0 measured; 9 filtered out; finished in 0s"
            lines += ["", "failures:", *(f"    {name}" for name in failed), ""]
        lines.append(
            f"test result: ok. {passed} passed; {len(failed)} failed; {ignored} ignored;"
            f" 0 measured; {filtered} filtered out; finished in 1s"
        )
        return "\n".join(lines) + "\n"

    two = {"a", "b"}
    for suites, listed, wanted in (
        ({"s": (two, log(passed=2))}, "", None),
        ({"s": (two, log("a"))}, "s a reason why\n", None),
        ({"s": (two, log("a"))}, "", "a new difference"),
        ({"s": (two, log("a"))}, "s a r\ns b r\n", "no longer differs"),
        ({"s": (two, log("a"))}, "s a r\ns z r\n", "no such case"),
        ({"s": (two | {"c"}, log("a", ignored=1))}, "s a r\ns c r\n", "did not run"),
        ({"s": (two | {"c"}, log("a"))}, "s a r\n", "2 cases ended, of 3"),
        ({"s": (two, "noise\n")}, "", "did not end"),
        ({"s": (two, log("a").rsplit("\nfailures:", 1)[0])}, "s a r\n", "did not end"),
        ({"s": (two, log("z"))}, "", "does not name"),
        ({"s": (two, log(passed=2))}, "t a r\n", "no such suite"),
        ({"s": (two, log(passed=2, filtered=5))}, "", "did not end"),
        ({"clock_sets": (two, log(passed=2, filtered=5))}, "", None),
        ({"clock_sets": (two, log("a", filtered=5))}, "", "a new difference"),
        ({"clock_sets": (set(), "no clock_sets cases listed\n")}, "", "did not end"),
    ):
        problems = judge(suites, known(listed))[0]
        if (wanted is None) != (not problems) or (wanted and wanted not in problems[0]):
            raise AssertionError(f"wanted {wanted}: {problems}")
    differs = (
        "test a ... \nthread 'a' (7) panicked at x.rs:1:2:\nstdout differs\n  native:   \0n=13\n"
        "  emulated: n=0\nnote: run with `RUST_BACKTRACE=1`\ntest a ... FAILED\n"
        "thread 'ab' (8) panicked at x.rs:1:2:\nanother case\n"
    )
    wanted = ["thread 'a' (7) panicked at x.rs:1:2:", "stdout differs", "  native:   n=13", "  emulated: n=0"]
    if said("a", differs) != wanted:
        raise AssertionError(f"wrong lines: {said('a', differs)}")
    if said("a", differs, most=1, width=6) != ["thread", "(3 more lines)"]:
        raise AssertionError("the lines are not cut")
    problem = judge({"s": (two, differs + log("a"))}, {})[0][0]
    if not problem.endswith("list" + "".join(f"\n      {line}" for line in wanted)):
        raise AssertionError(f"the problem does not show its lines: {problem}")
    for text in ("s a\n", "s a r\ns a r\n", "s b r\ns a r\n"):
        try:
            known(text)
        except ValueError:
            continue
        raise AssertionError(f"not refused: {text!r}")
    with tempfile.TemporaryDirectory() as empty:
        if load(Path(empty)) != {}:
            raise AssertionError("no results must give no suites")
    source = "linux_version!(7, 4, 0);\n"
    for tag, same in (("v7.4-rc7", True), ("v7.4", True), ("v7.5-rc1", False), ("v8.4", False)):
        if (drift(tag, source) is None) != same:
            raise AssertionError(f"wrong drift: {tag}")
    drift("v7.4", REPORTED.read_text(encoding="utf-8"))
    known((Path(__file__).parent / "known-differences.txt").read_text(encoding="utf-8"))
    print("differences ready")


def load(results):
    suites = {}
    for path in sorted(results.glob("logs/*.cases")):
        log = path.with_suffix(".log")
        text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
        suites[path.stem] = (set(path.read_text(encoding="utf-8").split()), text)
    return suites


def main():
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        return 0
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    results = Path(sys.argv[1])
    listed = known(Path(sys.argv[2]).read_text(encoding="utf-8"))
    if not (results / "logs/tests.list").exists():
        print("The virtual machine did not start the suites: see the step that runs it.")
        return 1
    suites = load(results)
    wanted = {line.split()[0] for line in (results / "logs/tests.list").read_text().splitlines()}
    problems, ran, failures = judge(suites, listed)
    problems += [f"{suite}: it did not start" for suite in sorted(wanted - set(suites))]
    if not (results / "finished").exists():
        problems.insert(
            0, "the virtual machine stopped, at its time limit or by itself, before every suite ran"
        )
    kernel = (results / "kernel").read_text().strip()
    print(f"Linux {kernel}: {ran} cases ran, {failures} differ, {len(listed)} are listed.\n")
    tag = json.loads((Path(__file__).parent / "kernel.json").read_text())["tag"]
    notice = drift(tag, REPORTED.read_text(encoding="utf-8"))
    if notice:
        print(f"{notice}\n")
    if problems:
        print(f"{len(problems)} problems:\n")
        print("\n".join(f"- {problem}" for problem in problems))
        return 1
    print("Every difference is a known one.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
