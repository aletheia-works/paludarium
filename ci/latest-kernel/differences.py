"""Compares the differential suites' results on the latest kernel with the known differences.

    differences.py <results directory> <known-differences.txt>
    differences.py --self-test

The results are what run-suites.sh left: for each suite, logs/<suite>.cases,
logs/<suite>.ignored and logs/<suite>.log. It fails for a case that fails and is
not listed, for a listed case that passes, is ignored or does not exist, for a
suite that did not end and when the virtual machine did not start them. Of each new difference, up to
SHOWN of them, it prints what the harness said of it, the lines that differ. It
fails too, with other words, for a case the kernel locked up in (LOCKUP). It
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
# the clock, and diff_processes' task_limits, which set kernel.threads-max or
# change the machine's own /dev, /proc and /sys, and so run last and alone; and
# diff_processes itself, without the cases of side-by-side.txt, which run first,
# each with a log of its own (SIDE_BY_SIDE), and without the one that can lock the
# kernel up, which runs after all else (LOCKUP).
SIDE_BY_SIDE = "side_by_side"
LOCKUP = "perf_throttle"
FILTERED = {"clock_sets", "task_limits", "diff_processes", SIDE_BY_SIDE, LOCKUP}

# What the kernel says of a CPU that LOCKUP's guest holds, which run-suites.sh waits
# for with this same pattern, and what the harness says of a case that ran out of
# time in its native run, or as a whole when even that did not end in time.
LOCKED = r"soft lockup - CPU#[0-9]+ stuck for [0-9]+s! \[perf:[0-9]+\]"
OUT_OF_TIME = re.compile(
    r'"native run of \S+ timed out"'
    r"|^\S+: (out of its \d+ seconds|cannot kill the process group out of time)$",
    re.M,
)

# The new differences whose lines are printed, how many lines of each, which holds
# every row the harness shows of both outputs, and of all, cut to how many
# characters: together under the 1 MiB past which GitHub drops a step's summary,
# though a broken kernel fails every case.
SHOWN, LINES, ALL_LINES, WIDTH = 30, 170, 700, 300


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


def said(case, log, where, most=LINES):
    """What `case` said as it failed, each time: its panics' lines, up to the
    note on backtraces, at most `most` of them: past those, the last says that
    the rest is in the artifact's log `where`."""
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
    if len(lines) <= most:
        return lines
    return [
        *lines[: most - 1],
        f"({len(lines) - most + 1} more lines in the artifact's logs/{where})",
    ]


def apart(cases, logs):
    """For cases that each ran in a process with a log of its own: those that
    failed, those that did not end or cannot be counted, and why."""
    names, uncounted, why = set(), set(), []
    for case in sorted(cases):
        failed, broken = outcome({case}, set(), logs.get(case, ""), filtered=True)
        if broken:
            uncounted.add(case)
            why.append(f"{case}: {broken}")
        else:
            names |= failed
    why += [f"{case}: a log of no listed case" for case in sorted(set(logs) - cases)]
    return names, uncounted, why


def locked_up(log, messages):
    """Whether LOCKUP's case, whose log this is, has no result because the
    kernel locked up in its guest, as the kernel's `messages` while it ran say:
    its native run or the whole case did not end in time. A failure that is
    not of time, such as an output that differs, is one whatever the kernel
    said."""
    if not re.search(LOCKED, messages):
        return False
    if re.search(r"^(stdout|stderr|exit status) differs", log, re.M):
        return False
    if '"emulated run of ' in log:
        return False
    return not RESULT.search(log) or bool(OUT_OF_TIME.search(log))


def missing(suites, every):
    """The problems if diff_processes, side_by_side and LOCKUP together are not
    `every` case of the binary, each once. If diff_processes did not start, that
    is said once and not of each of its cases."""
    main, side, last = (
        suites.get(name, (set(),))[0] for name in ("diff_processes", SIDE_BY_SIDE, LOCKUP)
    )
    return [
        f"{case}: {what}"
        for cases, what in (
            (
                every - main - side - last if "diff_processes" in suites else (),
                f"in none of diff_processes, side_by_side and {LOCKUP}",
            ),
            (main & side, "in both diff_processes and side_by_side"),
            (main & last, f"in both diff_processes and {LOCKUP}"),
            (side & last, f"in both side_by_side and {LOCKUP}"),
            (side - every, "in side-by-side.txt, but there is no such case"),
            (last - every, f"run as {LOCKUP}, but there is no such case"),
        )
        for case in sorted(cases)
    ]


def judge(suites, listed, messages=""):
    """The problems, how many cases ran and failed, and the suites not counted,
    or not all of whose cases are. The `messages` are the kernel's while LOCKUP
    ran: a case it locked up in has no result, which is a problem and no
    difference."""
    problems, ran, failures, new, uncounted, room = [], 0, 0, 0, [], ALL_LINES
    for suite, (cases, ignored, log) in sorted(suites.items()):
        left = set()
        if suite == LOCKUP and locked_up(log, messages):
            problems.append(
                f"{suite}: not measured, as the kernel locked up while it ran (the artifact's"
                f" logs/{suite}.dmesg). This says nothing of the other cases; a change to perf"
                " events needs a run that measures it"
            )
            uncounted.append(suite)
            continue
        if isinstance(log, dict):
            failed, left, why = apart(cases, log)
            problems += [f"{suite}: {broken}" for broken in why]
            if why:
                uncounted.append(suite)
        else:
            failed, broken = outcome(cases, ignored, log, suite in FILTERED)
            if broken:
                problems.append(f"{suite}: {broken}")
                uncounted.append(suite)
                continue
        ran += len(cases) - len(ignored) - len(left)
        failures += len(failed)
        expected = {case for name, case in listed if name == suite}
        for case in sorted(failed - expected):
            new += 1
            problem = f"{suite} {case}: a new difference, not in the list"
            text, where = log, f"{suite}.log"
            if isinstance(log, dict):
                text, where = log[case], f"{suite}/{case.removeprefix('linux::')}"
            lines = said(case, text, where, min(LINES, room)) if new <= SHOWN and room > 0 else []
            room -= len(lines)
            if lines:
                # A fenced block in the list item, which keeps the lines apart.
                block = ["", "", "  ```text", *(f"  {line}" for line in lines), "  ```"]
                problem += "\n".join(block)
            else:
                problem += f"; see the artifact's logs/{where}"
            problems.append(problem)
        for case in sorted(expected - failed - left):
            if case not in cases:
                problems.append(f"{suite} {case}: listed, but there is no such case")
            elif case in ignored:
                problems.append(f"{suite} {case}: listed, but it did not run")
            else:
                problems.append(f"{suite} {case}: no longer differs; remove it from the list")
    for suite in sorted({name for name, _ in listed} - set(suites)):
        problems.append(f"{suite}: listed, but there is no such suite")
    return problems, ran, failures, uncounted


def summary(kernel, ran, failures, listed, uncounted):
    """The line above the problems."""
    text = f"Linux {kernel}: {ran} cases ran, {failures} differ, {listed} are listed."
    if uncounted:
        text += f" NOT COUNTED, {len(uncounted)} suites: {', '.join(uncounted)}."
    return text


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
    if said("a", differs, "s.log") != wanted:
        raise AssertionError(f"wrong lines: {said('a', differs, 's.log')}")
    problem = judge({"s": (two, none, differs + log("a"))}, {})[0][0]
    if not problem.endswith("list\n\n  ```text\n  " + "\n  ".join(wanted) + "\n  ```"):
        raise AssertionError(f"the problem does not show its lines: {problem}")
    # Cases that ran side by side, each with a log of its own.
    side = {"a": differs + log("a", passed=0, filtered=9), "b": log(filtered=9)}
    for logs, wanted_problem in (
        (side, "a new difference"),
        ({"b": side["b"]}, "a: the suite did not end"),
        ({"a": log(passed=0, filtered=9), "b": side["b"]}, "a: 0 cases ended, of 1"),
        ({"a": side["b"], "b": side["b"], "c": side["b"]}, "c: a log of no listed case"),
        ({"a": side["b"], "b": side["b"]}, None),
    ):
        problems, ran, failures, uncounted = judge({SIDE_BY_SIDE: (two, none, logs)}, {})
        if (wanted_problem or "") not in "".join(problems) or bool(problems) != bool(
            wanted_problem
        ):
            raise AssertionError(f"wanted {wanted_problem}: {problems}")
        ended = sum("test result" in logs.get(case, "") for case in two)
        if wanted_problem != "a: 0 cases ended, of 1" and ran != ended:
            raise AssertionError(f"wrong count: {ran} ran, of {ended} that ended")
        if bool(uncounted) != (wanted_problem not in (None, "a new difference")):
            raise AssertionError(f"wrong suites not counted: {uncounted}")
        if logs is side and (ran, failures, wanted[2] in problems[0]) != (2, 1, True):
            raise AssertionError(f"the rows of a case side by side are not shown: {problems}")
    # One that did not end hides neither the rows of the others nor what is listed.
    logs = {"b": differs.replace("'a'", "'b'") + log("b", passed=0, filtered=9)}
    problems, ran, failures, uncounted = judge(
        {SIDE_BY_SIDE: (two, none, logs)}, {(SIDE_BY_SIDE, "a"): "r"}
    )
    if (len(problems), ran, failures, uncounted) != (2, 1, 1, [SIDE_BY_SIDE]) or (
        wanted[2] not in problems[1]
    ):
        raise AssertionError(f"a case that did not end hides another: {problems}")
    if "NOT COUNTED, 1 suites: s." not in summary("7", 1, 0, 0, ["s"]):
        raise AssertionError("the summary does not name the suites not counted")
    parts = {"diff_processes": ({"a", "b"}, none, ""), SIDE_BY_SIDE: ({"b", "c"}, none, {})}
    if [line.split(":")[0] for line in missing(parts, {"a", "b", "d"})] != ["d", "b", "c"]:
        raise AssertionError(f"wrong cases missing: {missing(parts, {'a', 'b', 'd'})}")
    if missing(
        {"diff_processes": parts["diff_processes"], SIDE_BY_SIDE: ({"c"},)}, {"a", "b", "c"}
    ):
        raise AssertionError("each case in one part must pass")
    if missing({SIDE_BY_SIDE: ({"c"},)}, {"a", "b", "c"}):
        raise AssertionError("a suite that did not start must not be said of each case")
    if [line.split(": ")[1] for line in missing({**parts, LOCKUP: ({"a", "z"},)}, set("abcz"))] != [
        "in both diff_processes and side_by_side",
        f"in both diff_processes and {LOCKUP}",
    ]:
        raise AssertionError("the case that runs last is not told from the others")
    alone = {"diff_processes": ({"a"},), SIDE_BY_SIDE: ({"b"},)}
    for last, every, wanted_problem in (
        ({"c"}, "abc", None),
        (set(), "abc", "c: in none of"),
        ({"c"}, "ab", "c: run as"),
    ):
        problems = missing({**alone, LOCKUP: (last,)}, set(every))
        if (len(problems), wanted_problem or "") != (
            int(wanted_problem is not None),
            "".join(problems)[: len(wanted_problem or "")],
        ):
            raise AssertionError(f"wanted {wanted_problem}: {problems}")
    # The kernel locking up in LOCKUP's case is no difference, and no pass.
    locked = "[  9.1] watchdog: BUG: soft lockup - CPU#0 stuck for 22s! [perf:17]\n"
    late = (
        "thread 'a' (7) panicked at x.rs:1:2:\ncalled `Result::unwrap()` on an `Err` value:"
        ' "native run of /usr/bin/sudo timed out"\n'
    )
    emulated = late.replace("native run", "emulated run")
    whole = "thread 'a' (7) panicked at x.rs:1:2:\na: out of its 60 seconds\n"
    unkilled = whole.replace("out of its 60 seconds", "cannot kill the process group out of time")
    other = locked.replace("perf", "kworker/0:1")
    fails, passes = log("a", passed=0, filtered=9), log(filtered=9)
    for text, said_by_kernel, wanted_problem in (
        (late + fails, locked, "not measured"),
        ("noise\n", locked, "not measured"),
        ("", locked, "not measured"),
        # The whole case out of time, before or without its native run's own word.
        (whole + fails, locked, "not measured"),
        (unkilled + fails, locked, "not measured"),
        (late + whole + fails, locked, "not measured"),
        # Another task's lockup told of first, and one told of alone.
        (late + fails, other + locked, "not measured"),
        (late + fails, other, "a new difference"),
        (whole + fails, "", "a new difference"),
        (whole + fails, other, "a new difference"),
        (emulated + whole + fails, locked, "a new difference"),
        (differs + whole + fails, locked, "a new difference"),
        # A normal failure, with a lockup or without one.
        (late + fails, "", "a new difference"),
        (late + fails, "[  9.1] rcu: a stall\n", "a new difference"),
        (late + fails, locked.replace("perf", "tcp"), "a new difference"),
        (emulated + fails, locked, "a new difference"),
        (differs + fails, locked, "a new difference"),
        (differs + late + fails, locked.replace("22s", "131s"), "a new difference"),
        # One that did not run, and one that passed.
        ("noise\n", "", "did not end"),
        (log(passed=0, filtered=10), locked, "0 cases ended, of 1"),
        (passes, "", None),
        (passes, locked, None),
    ):
        for listed in ({}, {(LOCKUP, "a"): "r"}):
            suites = {LOCKUP: ({"a"}, none, text), "s": (two, none, log(passed=2))}
            problems, ran, failures, uncounted = judge(suites, listed, said_by_kernel)
            wanted_now = wanted_problem
            if listed and wanted_problem in (None, "a new difference"):
                wanted_now = None if wanted_problem else "no longer differs"
            if len(problems) != (wanted_now is not None) or (wanted_now or "") not in "".join(
                problems
            ):
                raise AssertionError(f"wanted {wanted_now}: {problems}")
            measured = wanted_problem in (None, "a new difference")
            if (ran, failures, uncounted) != (
                2 + measured,
                int(wanted_problem == "a new difference"),
                [] if measured else [LOCKUP],
            ):
                raise AssertionError(f"wrong count for {wanted_problem}: {ran} {uncounted}")
    # The script waits for the very line that counts.
    script = (Path(__file__).parent / "run-suites.sh").read_text(encoding="utf-8")
    if f"grep -qaE '{LOCKED}' /vm/logs/{LOCKUP}.dmesg && break" not in script:
        raise AssertionError("run-suites.sh waits for another line than LOCKED")
    # The same in another suite is a failure like any other.
    if "a new difference" not in judge({"s": (two, none, late + log("a"))}, {}, locked)[0][0]:
        raise AssertionError("a lockup excuses another suite")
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
    shown = -(-ALL_LINES // LINES)
    if len(problems) != len(many) or sum("```" in problem for problem in problems) != shown:
        raise AssertionError("not every case is named, or not the first ones are shown")
    if not problems[SHOWN].endswith("; see the artifact's logs/s.log"):
        raise AssertionError(f"it does not say where the lines are: {problems[SHOWN]}")
    if "  (7 more lines in the artifact's logs/s.log)\n" not in problems[0]:
        raise AssertionError(f"the lines are not cut: {problems[0]}")
    if (
        sum(problem.count("\n  |") + problem.count(" more lines in ") for problem in problems)
        != ALL_LINES
    ):
        raise AssertionError("not as many lines as there is room for are shown")
    # Both outputs of a case fit, each with as many rows as the harness shows.
    rows = "  native:   1\n  emulated: 2\n" * 40 + "  (3 more rows differ)\n"
    both = f"thread 'a' (7) panicked at x.rs:1:2:\nstdout differs\n{rows}stderr differs\n{rows}status\n"
    if len(said("a", both, "s.log")) != 166 or said("a", both, "s.log")[-1] != "| status":
        raise AssertionError(f"both outputs do not fit: {len(said('a', both, 's.log'))}")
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
        if path.stem == SIDE_BY_SIDE:
            text = {
                # An artifact's file names hold no colon, so they leave it out.
                f"linux::{file.name}": file.read_text(encoding="utf-8", errors="replace")
                for file in (path.parent / SIDE_BY_SIDE).glob("*")
            }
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
    messages = results / f"logs/{LOCKUP}.dmesg"
    messages = messages.read_text(encoding="utf-8", errors="replace") if messages.exists() else ""
    problems, ran, failures, uncounted = judge(suites, listed, messages)
    every = results / "logs/diff_processes.all"
    if every.exists():
        problems += missing(suites, set(every.read_text(encoding="utf-8").split()))
    unstarted = sorted(wanted - set(suites))
    problems += [f"{suite}: it did not start" for suite in unstarted]
    if not (results / "finished").exists():
        problems.insert(
            0, "the virtual machine stopped, at its time limit or by itself, before every suite ran"
        )
    kernel = (results / "kernel").read_text().strip()
    print(summary(kernel, ran, failures, len(listed), uncounted + unstarted) + "\n")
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
