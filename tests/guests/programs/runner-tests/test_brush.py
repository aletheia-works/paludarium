"""The brush comparison accepts only exact rows from the same binary, and lists every mismatch."""

import contextlib
import copy
import io
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from brush import arguments, cases, compare_brush
from evidence import digest


def row(exit_code, stdout="", stderr=""):
    return {
        "exit": exit_code,
        "timed_out": False,
        "stdout": stdout,
        "stderr": stderr,
        "wall_seconds": 0.1,
        "stop": f"None\nOk(Exited({exit_code}))",
    }


class BrushTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.guests = pathlib.Path(self.directory.name)
        (self.guests / "brush").write_bytes(b"brush")
        rows = {
            case["name"]: row(index % 3, f"out {index}\n") for index, case in enumerate(cases())
        }
        self.native = {"brush": {"binary_sha256": digest(self.guests / "brush"), "rows": rows}}

    def tearDown(self):
        self.directory.cleanup()

    def run_with(self, native, change=lambda name, row: row):
        recorded = {}

        def run_case(case):
            return change(case["name"], copy.deepcopy(self.native["brush"]["rows"][case["name"]]))

        with contextlib.redirect_stdout(io.StringIO()):
            compare_brush(native, self.guests, run_case, recorded.__setitem__)
        self.assertEqual(list(recorded), list(native["brush"]["rows"]))
        return recorded

    def test_exact_rows_pass(self):
        self.run_with(self.native)

    def test_other_bytes_rejected(self):
        native = copy.deepcopy(self.native)
        native["brush"]["binary_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            self.run_with(native)
        with self.assertRaises(ValueError):
            self.run_with({})

    def test_missing_or_reordered_rows_rejected(self):
        native = copy.deepcopy(self.native)
        rows = native["brush"]["rows"]
        native["brush"]["rows"] = dict(reversed(list(rows.items())))
        with self.assertRaises(ValueError):
            self.run_with(native)
        native["brush"]["rows"] = dict(list(rows.items())[1:])
        with self.assertRaises(ValueError):
            self.run_with(native)

    def test_mismatch_rejected(self):
        for field, value in [
            ("exit", 7),
            ("timed_out", True),
            ("stdout", "other\n"),
            ("stderr", "brush: other\n"),
            ("stop", "None\nErr(Timeout)"),
        ]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.run_with(
                    self.native, lambda name, row, field=field, value=value: {**row, field: value}
                )

    def test_every_mismatch_is_listed(self):
        with self.assertRaises(ValueError) as raised:
            self.run_with(self.native, lambda name, row: {**row, "stdout": "other\n"})
        self.assertEqual(str(raised.exception).count("stdout mismatch"), len(cases()))

    def test_a_script_is_one_argument_on_one_line(self):
        names = [case["name"] for case in cases()]
        self.assertEqual(len(names), len(set(names)))
        for case in cases():
            self.assertEqual(arguments(case), ["-c", case["script"]])
            self.assertNotIn("\n", case["script"])


if __name__ == "__main__":
    unittest.main()
