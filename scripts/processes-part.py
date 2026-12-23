#!/usr/bin/env python3
"""Runs one of the two parts of diff_processes' cases, for CI's jobs that share them.

    processes-part.py 1|2 --test diff_processes
    processes-part.py --self-test

Both parts take the cases from the test binary's own list, by their place in it,
so each case is in exactly one. It fails if the part's cases did not all run.
"""

import re
import subprocess
import sys

CARGO = ["cargo", "test", "--locked", "-p", "paludarium-harness"]
TEST = ["--test", "diff_processes"]
RESULT = re.compile(
    r"^test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored; \d+ measured; (\d+) filtered out"
)
# Of every OF cases, the first part takes those at these places, and the second
# the others: the first job runs the other suites too, for about five minutes.
OF, FIRST = 12, (0, 2, 4, 6, 8)


def part(cases, number):
    """The cases of part `number`, 1 or 2."""
    return [case for at, case in enumerate(cases) if (at % OF in FIRST) == (number == 1)]


def listed(text):
    """The cases a test binary's --list names."""
    return re.findall(r"^(\S+): test$", text, re.M)


def missing(result, wanted, every):
    """Why the last result, as RESULT's numbers, is not of `wanted` of `every`
    case, or None."""
    if result is None:
        return "the tests did not end"
    passed, failed, ignored, filtered = result
    if (passed + failed + ignored, filtered) != (wanted, every - wanted):
        return (
            f"{passed + failed + ignored} cases ended and {filtered} were left out,"
            f" of {wanted} and {every - wanted}"
        )
    return None


def self_test():
    for count in (1, 11, 12, 13, 998):
        cases = [f"c{number}" for number in range(count)]
        parts = [part(cases, number) for number in (1, 2)]
        if sorted(parts[0] + parts[1]) != sorted(cases):
            raise AssertionError(f"not every case once, of {count}")
    if listed("a::b: test\nc: benchmark\nd: test\n\n2 tests, 1 benchmark\n") != ["a::b", "d"]:
        raise AssertionError("wrong cases listed")
    for result, right in (
        ((3, 1, 1, 7), True),
        ((3, 1, 0, 8), False),
        ((3, 1, 1, 8), False),
        ((0, 0, 0, 12), False),
        (None, False),
    ):
        if (missing(result, 5, 12) is None) != right:
            raise AssertionError(f"wrong judgement of {result}")
    line = "test result: ok. 4 passed; 0 failed; 1 ignored; 0 measured; 7 filtered out; finished"
    if not RESULT.match(line):
        raise AssertionError("the result line is not read")
    print("processes-part ready")


def main():
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        return 0
    if sys.argv[1:] not in (["1", *TEST], ["2", *TEST]):
        print(__doc__)
        return 2
    every = listed(
        subprocess.run(
            [*CARGO, *TEST, "--", "--list"], check=True, stdout=subprocess.PIPE, text=True
        ).stdout
    )
    cases = part(every, int(sys.argv[1]))
    if not cases:
        print("diff_processes lists no cases")
        return 1
    print(f"part {sys.argv[1]}: {len(cases)} of {len(every)} cases", flush=True)
    result = None
    with subprocess.Popen(
        [*CARGO, *TEST, "--", "--exact", "--nocapture", *cases], stdout=subprocess.PIPE
    ) as tests:
        for line in tests.stdout:
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()
            # A case can start a test program too, which prints one before.
            match = RESULT.match(line.decode(errors="replace"))
            if match:
                result = tuple(int(number) for number in match.groups())
    why = missing(result, len(cases), len(every))
    if why:
        print(f"part {sys.argv[1]}: {why}")
    return 1 if why else tests.returncode


if __name__ == "__main__":
    sys.exit(main())
