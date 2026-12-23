"""Compares the differential suites' results on the latest kernel with the known differences.

    differences.py <results directory> <known-differences.txt>
    differences.py --self-test

The results are what run-suites.sh left: for each suite, logs/<suite>.cases,
logs/<suite>.ignored and logs/<suite>.log. It fails for a case that fails and is
not listed, for a listed case that passes, is ignored or does not exist, for a
suite that did not end and when the virtual machine did not start them. Of each new difference, up to
SHOWN of them, it prints what the harness said of it, the lines that differ. It
also says, without failing, when the kernel's version is not the one the
emulator reports.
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
# the clock, and diff_processes' task_limits, which set kernel.threads-max, and
# so run last and alone.
FILTERED = {"clock_sets", "task_limits"}

# The new differences whose lines are printed, and how many lines of each, cut
# to how many characters: together well under the 1 MiB past which GitHub drops
# a step's summary, though a broken kernel fails every case.
SHOWN, LINES, WIDTH = 30, 20, 300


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


def outcome(cases, skipped, log, filtered=False):
    """A suite's failed cases, or why its log does not say. It must have
    ignored as many as the `skipped` its binary lists: the log's own lines on
    them can be broken by what else a case prints, such as a test program it
    starts. Only a suite run `filtered` may end with cases filtered out."""
    ends = list(RESULT.finditer(log))
    if not ends or (int(ends[-1][4]) != 0 and not filtered):
        return None, "the suite did not end"
    passed, failed, ignored = (int(ends[-1][i]) for i in (1, 2, 3))
    if passed + failed + ignored != len(cases):
        return None, f"{passed + failed + ignored} cases ended, of {len(cases)}"
    if ignored != len(skipped) or not skipped <= cases:
        return None, f"{ignored} cases were ignored, and the binary lists {len(skipped)}"
    names = set()
    if failed:
        listed = log[: ends[-1].start()].rpartition("\nfailures:\n")[2]
        names = {line.strip() for line in listed.splitlines() if line.startswith("    ")}
    if len(names) != failed or not names <= cases:
        return None, "the log does not name every failed case"
    return names, None


def quoted(line):
    """`line`, which can hold any bytes a guest wrote, safe to print in a job's
    log and in a fenced block of its summary: what does not print is escaped,
    and the runner takes no workflow command from it, neither `::name::`, which
    counts after spaces too but not after the bar, nor `##[name]`, which counts
    anywhere."""
    shown = "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in line)
    return "| " + shown.replace("##[", "##\\[")[:WIDTH]


def said(case, log):
    """What `case` said as it failed, each time: its panics' lines, up to the
    note on backtraces, at most LINES of them."""
    lines, inside = [], False
    for line in log.split("\n"):
        # A guest's output can leave NULs before a line of the harness's.
        start = line.lstrip("\0")
        if re.match(rf"thread '{re.escape(case)}' .*panicked at ", start):
            inside = True
        elif start.startswith(("note: run with", "test ", "failures:", "thread '")):
            inside = False
        if inside and start.strip():
            lines.append(quoted(line))
    more = len(lines) - LINES
    return lines[:LINES] + ([f"({more} more lines)"] if more > 0 else [])


def judge(suites, listed):
    """The problems, and how many cases ran and failed."""
    problems, ran, failures, new = [], 0, 0, 0
    for suite, (cases, ignored, log) in sorted(suites.items()):
        failed, broken = outcome(cases, ignored, log, suite in FILTERED)
        if broken:
            problems.append(f"{suite}: {broken}")
            continue
        ran += len(cases) - len(ignored)
        failures += len(failed)
        expected = {case for name, case in listed if name == suite}
        for case in sorted(failed - expected):
            new += 1
            problem = f"{suite} {case}: a new difference, not in the list"
            lines = said(case, log) if new <= SHOWN else []
            if lines:
                # A fenced block in the list item, which keeps the lines apart.
                block = ["", "", "  ```text", *(f"  {line}" for line in lines), "  ```"]
                problem += "\n".join(block)
            else:
                problem += f"; see the artifact's logs/{suite}.log"
            problems.append(problem)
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
        lines = ["noise"]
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

    two, none = {"a", "b"}, set()
    for suites, listed, wanted in (
        ({"s": (two, none, log(passed=2))}, "", None),
        ({"s": (two, none, log("a"))}, "s a reason why\n", None),
        ({"s": (two, none, log("a"))}, "", "a new difference"),
        ({"s": (two, none, log("a"))}, "s a r\ns b r\n", "no longer differs"),
        ({"s": (two, none, log("a"))}, "s a r\ns z r\n", "no such case"),
        ({"s": (two | {"c"}, {"c"}, log("a", ignored=1))}, "s a r\ns c r\n", "did not run"),
        ({"s": (two | {"c"}, none, log("a"))}, "s a r\n", "2 cases ended, of 3"),
        ({"s": (two, none, "noise\n")}, "", "did not end"),
        ({"s": (two, none, log("a").rsplit("\nfailures:", 1)[0])}, "s a r\n", "did not end"),
        ({"s": (two, none, log("z"))}, "", "does not name"),
        ({"s": (two, none, log(passed=2))}, "t a r\n", "no such suite"),
        ({"s": (two, none, log(passed=2, filtered=5))}, "", "did not end"),
        ({"clock_sets": (two, none, log(passed=2, filtered=5))}, "", None),
        ({"clock_sets": (two, none, log("a", filtered=5))}, "", "a new difference"),
        ({"clock_sets": (none, none, "no clock_sets cases listed\n")}, "", "did not end"),
        ({"s": (two | {"c"}, {"c"}, log(passed=2, ignored=1))}, "", None),
        ({"s": (two | {"c"}, none, log(passed=2, ignored=1))}, "", "1 cases were ignored"),
        ({"s": (two | {"c"}, {"c"}, log(passed=3))}, "", "0 cases were ignored"),
        ({"s": (two | {"c"}, {"d"}, log(passed=2, ignored=1))}, "", "1 cases were ignored"),
    ):
        problems = judge(suites, known(listed))[0]
        if (wanted is None) != (not problems) or (wanted and wanted not in problems[0]):
            raise AssertionError(f"wanted {wanted}: {problems}")
    differs = (
        "test a ... \n\0thread 'a' (7) panicked at x.rs:1:2:\nstdout differs\n  native:   \0n=13\n"
        "  emulated: n=0\nnote: run with `RUST_BACKTRACE=1`\ntest a ... FAILED\n"
        "thread 'ab' (8) panicked at x.rs:1:2:\nanother case\n"
    )
    wanted = [
        "| \\x00thread 'a' (7) panicked at x.rs:1:2:",
        "| stdout differs",
        "|   native:   \\x00n=13",
        "|   emulated: n=0",
    ]
    if said("a", differs) != wanted:
        raise AssertionError(f"wrong lines: {said('a', differs)}")
    problem = judge({"s": (two, none, differs + log("a"))}, {})[0][0]
    if not problem.endswith("list\n\n  ```text\n  " + "\n  ".join(wanted) + "\n  ```"):
        raise AssertionError(f"the problem does not show its lines: {problem}")
    # What a guest writes neither is a workflow command, ends the block or a
    # line, nor reaches a terminal.
    for line, safe in (
        ("  ::stop-commands::x", "|   ::stop-commands::x"),
        ("a ##[error]b", "| a ##\\[error]b"),
        ("```", "| ```"),
        ("a\r::error::b", "| a\\r::error::b"),
        ("\x1b[31m\x85\u2028\u202e", "| \\x1b[31m\\x85\\u2028\\u202e"),
        ("é native", "| é native"),
    ):
        if quoted(line) != safe:
            raise AssertionError(f"not safe: {quoted(line)!r}")
    # Every case of a large suite failing, each with many long lines, stays
    # under the summary's limit.
    many = [f"c{number:04}" for number in range(2000)]
    long = ("\U0001f600" * 2 * WIDTH + "\n") * (LINES + 5)
    logs = "".join(
        f"thread '{case}' (7) panicked at x.rs:1:2:\n{long}" for case in many[: SHOWN + 1]
    )
    problems = judge({"s": (set(many), none, logs + log(*many, passed=0))}, {})[0]
    if len(problems) != len(many) or sum("```" in problem for problem in problems) != SHOWN:
        raise AssertionError("not every case is named, or not the first ones are shown")
    if not problems[SHOWN].endswith("; see the artifact's logs/s.log"):
        raise AssertionError(f"it does not say where the lines are: {problems[SHOWN]}")
    if "  (6 more lines)\n" not in problems[0]:
        raise AssertionError(f"the lines are not cut: {problems[0]}")
    if len("\n".join(problems).encode()) >= 1 << 20:
        raise AssertionError("the problems do not fit in a step's summary")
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
        cases, ignored = (
            set(file.read_text(encoding="utf-8").split())
            for file in (path, path.with_suffix(".ignored"))
        )
        suites[path.stem] = (cases, ignored, text)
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
