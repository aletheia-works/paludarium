"""brush's scripts, compared exactly with the fresh Linux rows on x86-64 Linux."""

import json
import pathlib

from evidence import digest
from runner import run

HERE = pathlib.Path(__file__).resolve().parent


def cases():
    return json.loads((HERE / "brush-cases.json").read_text())["cases"]


def arguments(case):
    """What brush is run with: the case's script as one command string."""
    return ["-c", case["script"]]


def observe_brush(guests, app, env):
    """Native rows, each in the unchanged fixture."""
    rows = {}
    for case in cases():
        row = run([str(guests / "brush"), *arguments(case)], cwd=app, env=env)
        if row["timed_out"]:
            raise ValueError("native brush timed out: " + case["name"])
        rows[case["name"]] = row
    return {"binary_sha256": digest(guests / "brush"), "rows": rows}


def compare_brush(native, guests, run_case, record):
    """Runs every case through `run_case(case)` in the unchanged fixture, before
    aube changes it, and passes each row to `record(name, row)` before checking it.
    """
    brush = native.get("brush")
    if brush is None or brush.get("binary_sha256") != digest(guests / "brush"):
        raise ValueError("native brush observed different bytes")
    names = [case["name"] for case in cases()]
    if list(brush.get("rows", {})) != names:
        raise ValueError("native brush rows missing, duplicated or reordered")
    failures = []
    for case in cases():
        row = run_case(case)
        record(case["name"], row)
        expected = brush["rows"][case["name"]]
        fields = ("exit", "timed_out", "stdout", "stderr", "wall_seconds")
        print(
            json.dumps(
                {
                    "case": "brush-" + case["name"],
                    "native": {k: expected[k] for k in fields},
                    "emulated": {k: row[k] for k in fields},
                }
            ),
            flush=True,
        )
        # The scripts print no path of their own, so rows match exactly, with
        # no root normalization.
        for field in ("timed_out", "exit", "stdout", "stderr"):
            if expected[field] != row[field]:
                failures.append(f"brush-{case['name']}: {field} mismatch")
        if row.get("stop") != f"None\nOk(Exited({expected['exit']}))":
            failures.append(f"brush-{case['name']}: guest did not exit by itself")
    # Every case runs before the first mismatch is raised, so one run lists
    # every difference.
    if failures:
        raise ValueError("; ".join(failures))
