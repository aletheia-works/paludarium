"""Fake external tools only; exercise the real receipt, license and ELF gates."""

import importlib.util
import json
import pathlib
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from unittest.mock import patch

HERE = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import evidence  # noqa: E402

spec = importlib.util.spec_from_file_location("programs_build_tests", HERE / "build.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)

LICENSE_FIXTURES = {
    "webpki-root-certs": (
        "CDLA-Permissive-2.0",
        "LICENSE",
        "Community Data License Agreement full fixture 2.1.",
    ),
    "option-ext": ("MPL-2.0", "LICENSE.txt", "Mozilla Public License Version 2.0 full fixture"),
    "notify": (
        "CC0-1.0",
        "LICENSE-CC0",
        "Creative Commons CC0 1.0 Universal full fixture Statement of Purpose",
    ),
    "tiny-keccak": ("CC0-1.0", "LICENSE", "CC0 1.0 Universal full fixture Statement of Purpose"),
    "terminfo": (
        "WTFPL",
        "LICENSE",
        "DO WHAT THE FUCK YOU WANT TO PUBLIC LICENSE full fixture Version 2",
    ),
    "colored": ("MPL-2.0", "LICENSE", "Mozilla Public License Version 2.0 full fixture"),
    "indent": (
        "MPL-2.0",
        "LICENSES/MPL-2.0.txt",
        "Mozilla Public License Version 2.0 full fixture",
    ),
}


def elf():
    data = bytearray(512)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HH", data, 16, 2, 62)
    struct.pack_into("<Q", data, 32, 64)
    struct.pack_into("<HH", data, 54, 56, 1)
    struct.pack_into("<IIQQQQQQ", data, 64, 1, 5, 0, 0, 0, 512, 512, 4096)
    return data


def locking(advisories, note):
    """A Cargo.lock that locks the crate versions `advisories` name."""
    crates = sorted({advisory["crate"] for advisory in advisories})
    packages = "".join(
        '\n[[package]]\nname = "{}"\nversion = "{}"\n'.format(*crate.split("@")) for crate in crates
    )
    return f"version = 4 # {note}\n{packages}"


class BuildIntegration(unittest.TestCase):
    def setUp(self):
        self.directory = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.upstream = self.directory / "source/aube"
        self.upstream.mkdir(parents=True)
        (self.upstream / "Cargo.lock").write_text("version = 4\n")
        (self.upstream / "Cargo.toml").write_text('[package]\nname="fixture"\nversion="1.0.0"\n')
        self.ripgrep = self.directory / "source/ripgrep"
        self.ripgrep.mkdir(parents=True)
        (self.ripgrep / "Cargo.lock").write_text("version = 4 # ripgrep\n")
        (self.ripgrep / "Cargo.toml").write_text('[package]\nname="ripgrep"\nversion="1.0.0"\n')
        self.lock = evidence.json_source_lock()
        for name, key in (("aube", "guest"), ("ripgrep", "ripgrep")):
            (self.directory / "source" / name / "Cargo.lock").write_text(
                locking(self.lock[f"{key}_advisory_exceptions"], name)
            )
        self.lock["aube"] = dict(
            self.lock["aube"], lock_sha256=evidence.digest(self.upstream / "Cargo.lock")
        )
        self.lock["ripgrep"] = dict(
            self.lock["ripgrep"], lock_sha256=evidence.digest(self.ripgrep / "Cargo.lock")
        )
        self.coreutils = self.directory / "source/coreutils"
        self.coreutils.mkdir(parents=True)
        (self.coreutils / "Cargo.lock").write_text(
            locking(self.lock["coreutils_advisory_exceptions"], "coreutils")
        )
        (self.coreutils / "Cargo.toml").write_text('[package]\nname="coreutils"\nversion="1.0.0"\n')
        self.lock["coreutils"] = dict(
            self.lock["coreutils"], lock_sha256=evidence.digest(self.coreutils / "Cargo.lock")
        )
        self.brush = self.directory / "source/brush"
        self.brush.mkdir(parents=True)
        (self.brush / "Cargo.lock").write_text(
            locking(self.lock["brush_advisory_exceptions"], "brush")
        )
        (self.brush / "Cargo.toml").write_text('[package]\nname="brush"\nversion="1.0.0"\n')
        self.lock["brush"] = dict(
            self.lock["brush"], lock_sha256=evidence.digest(self.brush / "Cargo.lock")
        )
        self.sources = {
            "aube": self.upstream,
            "ripgrep": self.ripgrep,
            "coreutils": self.coreutils,
            "brush": self.brush,
        }
        for name, source in self.sources.items():
            self.lock[name] = dict(self.lock[name], tree_sha256=evidence.tree_digest(source))
        self.metadata = {"packages": []}
        for exception in [
            *self.lock["guest_license_exceptions"],
            *self.lock["coreutils_license_exceptions"],
            # notify is coreutils' too: one package of it.
            *[
                e
                for e in self.lock["brush_license_exceptions"]
                if e not in self.lock["coreutils_license_exceptions"]
            ],
        ]:
            name, version = exception["crate"].split("@")
            license, file_name, text = LICENSE_FIXTURES[name]
            package = self.directory / "registry" / f"{name}-{version}"
            (package / file_name).parent.mkdir(parents=True)
            (package / file_name).write_text(text)
            self.metadata["packages"].append(
                {
                    "name": name,
                    "version": version,
                    "license": license,
                    "source": evidence.REGISTRY,
                    "manifest_path": str(package / "Cargo.toml"),
                }
            )

    def run_build(self, failure=None, mutate=False, hook=None):
        commands = []

        def command(args, cwd, log, env=None):
            commands.append(args)
            if hook:
                hook(args)
            if failure and failure in str(log):
                raise subprocess.CalledProcessError(1, args)
            if "build" in args:
                outputs = {
                    "aube": "aube",
                    "ripgrep": "rg",
                    "coreutils": "coreutils",
                    "brush": "brush",
                }
                name = next((n for n in outputs if n in args), "probe")
                output = outputs.get(name, "paludarium-probe")
                binary = (
                    self.directory / "targets" / name / self.lock["target"] / "release" / output
                )
                binary.parent.mkdir(parents=True)
                binary.write_bytes(elf())
                if mutate and name == "aube":
                    (self.upstream / "Cargo.toml").write_text("changed")

        with (
            patch.object(builder, "command", side_effect=command),
            patch.object(
                builder.json,
                "loads",
                side_effect=lambda data: self.metadata if "packages" in data else self.lock,
            ),
            patch.object(
                builder.subprocess,
                "check_output",
                side_effect=lambda args, **kw: (
                    json.dumps(self.metadata) if "metadata" in args else "fixture tool"
                ),
            ),
            patch.object(builder.subprocess, "run"),
            patch.object(builder.time, "sleep"),
        ):
            builder.build(self.directory)
        return json.loads((self.directory / "build-receipt.json").read_text()), commands

    def receipt(self):
        return json.loads((self.directory / "build-receipt.json").read_text())

    def test_successful_build_receipt_validates(self):
        receipt, commands = self.run_build()
        self.assertEqual(receipt["exit"], 0)
        evidence.validate(self.directory, receipt, self.lock)
        self.assertEqual(
            receipt["binaries"]["aube"]["lock_sha256"], self.lock["aube"]["lock_sha256"]
        )
        self.assertEqual(
            sorted(receipt["license_policy"]["licenses"]),
            ["option-ext@0.2.0", "webpki-root-certs@1.0.10"],
        )
        self.assertEqual(
            (self.directory / "licenses/option-ext-0.2.0-MPL-2.0.txt").read_text(),
            LICENSE_FIXTURES["option-ext"][2],
        )
        aube_commands = [args for args in commands if str(self.upstream / "Cargo.toml") in args]
        self.assertEqual(len(aube_commands), 3)
        self.assertTrue(all("--locked" in args for args in aube_commands))
        ripgrep_commands = [args for args in commands if str(self.ripgrep / "Cargo.toml") in args]
        self.assertEqual(len(ripgrep_commands), 3)
        self.assertIn(str(self.directory / "ripgrep-deny.toml"), ripgrep_commands[0])
        self.assertIn(str(self.directory / "ripgrep-deny.toml"), ripgrep_commands[1])
        self.assertEqual(receipt["audits"], dict.fromkeys(evidence.GUESTS, 0))
        self.assertEqual(receipt["ripgrep_source_before"], evidence.snapshot(self.ripgrep))
        self.assertEqual(receipt["coreutils_source_before"], evidence.snapshot(self.coreutils))
        coreutils_commands = [
            args for args in commands if str(self.coreutils / "Cargo.toml") in args
        ]
        self.assertEqual(len(coreutils_commands), 3)
        self.assertIn(str(self.directory / "coreutils-deny.toml"), coreutils_commands[0])
        self.assertIn(str(self.directory / "coreutils-deny.toml"), coreutils_commands[1])
        self.assertEqual(
            coreutils_commands[2][-6:],
            [
                "coreutils",
                "--bin",
                "coreutils",
                "--no-default-features",
                "--features",
                "feat_os_unix_musl",
            ],
        )
        self.assertEqual(
            (self.directory / "licenses/notify-8.2.2-CC0-1.0.txt").read_text(),
            LICENSE_FIXTURES["notify"][2],
        )
        self.assertEqual(receipt["brush_source_before"], evidence.snapshot(self.brush))
        brush_commands = [args for args in commands if str(self.brush / "Cargo.toml") in args]
        self.assertEqual(len(brush_commands), 3)
        self.assertIn(str(self.directory / "brush-deny.toml"), brush_commands[0])
        self.assertIn(str(self.directory / "brush-deny.toml"), brush_commands[1])
        self.assertEqual(brush_commands[2][-4:], ["-p", "brush-shell", "--bin", "brush"])
        self.assertEqual(
            sorted(receipt["brush_license_policy"]["licenses"]),
            sorted(e["crate"] for e in evidence.BRUSH_LICENSE_EXCEPTIONS),
        )
        self.assertEqual(
            (self.directory / "licenses/indent-0.1.1-MPL-2.0.txt").read_text(),
            LICENSE_FIXTURES["indent"][2],
        )
        # Every audit runs before any guest is compiled.
        kinds = ["deny" if "deny" in args else "build" for args in commands[1:]]
        self.assertEqual(kinds, ["deny"] * 11 + ["build"] * 5)
        # The advisory database is fetched once; each guest's index is
        # fetched, and then the guest is checked offline against that copy.
        deny = [args for args in commands[1:] if "deny" in args]
        self.assertEqual(deny[0][-2:], ["fetch", "db"])
        self.assertEqual(sum(args[-2:] == ["fetch", "db"] for args in commands), 1)
        for fetched, checked in zip(deny[1::2], deny[2::2], strict=True):
            self.assertEqual(fetched[-2:], ["fetch", "index"])
            self.assertEqual(checked[-2:], ["--offline", "check"])
            self.assertEqual(fetched[:-2], checked[:-2])

    def test_only_the_approved_advisory_exceptions_are_added(self):
        receipt, _ = self.run_build()
        config = (self.directory / "aube-deny.toml").read_bytes()
        root = (HERE.parents[2] / "deny.toml").read_bytes()
        ignore = evidence.advisory_ignore(evidence.ADVISORY_EXCEPTIONS)
        self.assertEqual(
            config, root.replace(evidence.ROOT_IGNORE, ignore) + evidence.LICENSE_SUFFIX
        )
        self.assertEqual(receipt["license_policy"]["advisories"], evidence.ADVISORY_EXCEPTIONS)
        # coreutils gets the root policy and its own exceptions only.
        coreutils = evidence.advisory_ignore(evidence.COREUTILS_ADVISORY_EXCEPTIONS)
        self.assertEqual(
            (self.directory / "coreutils-deny.toml").read_bytes(),
            root.replace(evidence.ROOT_IGNORE, coreutils) + evidence.COREUTILS_LICENSE_SUFFIX,
        )
        self.assertEqual(
            receipt["coreutils_license_policy"]["advisories"],
            evidence.COREUTILS_ADVISORY_EXCEPTIONS,
        )
        # brush gets the root policy and its own exceptions only.
        brush = evidence.advisory_ignore(evidence.BRUSH_ADVISORY_EXCEPTIONS)
        self.assertEqual(
            (self.directory / "brush-deny.toml").read_bytes(),
            root.replace(evidence.ROOT_IGNORE, brush) + evidence.BRUSH_LICENSE_SUFFIX,
        )
        self.assertEqual(
            receipt["brush_license_policy"]["advisories"],
            evidence.BRUSH_ADVISORY_EXCEPTIONS,
        )
        # ripgrep gets the root policy and its own advisory exceptions only.
        ripgrep = evidence.advisory_ignore(evidence.RIPGREP_ADVISORY_EXCEPTIONS)
        self.assertEqual(
            (self.directory / "ripgrep-deny.toml").read_bytes(),
            root.replace(evidence.ROOT_IGNORE, ripgrep),
        )
        self.assertEqual(
            receipt["ripgrep_advisory_policy"]["advisories"],
            evidence.RIPGREP_ADVISORY_EXCEPTIONS,
        )

    def test_audit_failure_propagates_before_any_build(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_build(failure="aube-dependencies")
        receipt = self.receipt()
        self.assertEqual(receipt["exit"], 1)
        self.assertNotIn("aube", receipt["audits"])
        self.assertEqual(receipt["binaries"], {})

    def test_exception_for_a_version_the_guest_does_not_lock_stops_the_build(self):
        # An exception is for the crate version it names, and for no other.
        # The entries are made up, so that a guest with no exception left is
        # checked the same way.
        for name, key, source in (
            ("aube", "guest", self.upstream),
            ("ripgrep", "ripgrep", self.ripgrep),
            ("coreutils", "coreutils", self.coreutils),
            ("brush", "brush", self.brush),
        ):
            kept_lock = (source / "Cargo.lock").read_text()
            kept = self.lock[f"{key}_advisory_exceptions"]
            (source / "Cargo.lock").write_text(
                kept_lock + '\n[[package]]\nname = "held"\nversion = "1.0.0"\n'
            )
            self.lock[name] = dict(
                self.lock[name],
                lock_sha256=evidence.digest(source / "Cargo.lock"),
                tree_sha256=evidence.tree_digest(source),
            )
            for crate in ("held@1.0.1", "absent@1.0.0"):
                for made_up in (
                    {"crate": crate, "reason": "made up"},
                    {"id": "RUSTSEC-0000-0000", "crate": crate, "reason": "made up"},
                ):
                    with self.subTest(guest=name, advisory=made_up):
                        self.lock[f"{key}_advisory_exceptions"] = [*kept, made_up]
                        with self.assertRaisesRegex(ValueError, "which is not locked"):
                            self.run_build()
                        receipt = self.receipt()
                        self.assertEqual(receipt["exit"], 1)
                        self.assertIn(crate, receipt["error"])
                        self.assertEqual(receipt["audits"], {})
                        self.assertEqual(receipt["binaries"], {})
            # The version the guest does lock gets past this check; the list
            # is then refused as another than the approved one.
            self.lock[f"{key}_advisory_exceptions"] = [
                *kept,
                {"crate": "held@1.0.0", "reason": "made up"},
            ]
            with (
                self.subTest(guest=name, advisory="held@1.0.0"),
                self.assertRaisesRegex(ValueError, f"unapproved {key} advisory exception"),
            ):
                self.run_build()
            self.lock[f"{key}_advisory_exceptions"] = kept
            (source / "Cargo.lock").write_text(kept_lock)
            self.lock[name] = dict(
                self.lock[name],
                lock_sha256=evidence.digest(source / "Cargo.lock"),
                tree_sha256=evidence.tree_digest(source),
            )

    def test_receipt_of_other_guests_than_the_fixed_ones_is_refused(self):
        receipt, _ = self.run_build()
        evidence.validate(self.directory, receipt, self.lock)
        # Against the checkout's own source-lock.json the fixture's lock
        # hashes are not the fixed ones.
        with self.assertRaisesRegex(ValueError, "fixed guests"):
            evidence.validate(self.directory, receipt)
        for key in ("toolchain", "target", "aube", "ripgrep", "coreutils", "brush"):
            with self.subTest(key=key):
                kept = receipt[key]
                receipt[key] = (
                    dict(kept, revision="0" * 40) if isinstance(kept, dict) else kept + "-other"
                )
                with self.assertRaisesRegex(ValueError, "fixed guests"):
                    evidence.validate(self.directory, receipt, self.lock)
                receipt[key] = kept
        for name in ("aube", "ripgrep", "coreutils", "brush"):
            with self.subTest(tree=name):
                kept = receipt[name]
                receipt[name] = dict(kept, tree_sha256="0" * 64)
                with self.assertRaisesRegex(ValueError, "fixed guests"):
                    evidence.validate(self.directory, receipt, self.lock)
                receipt[name] = kept
            with self.subTest(binary=name):
                kept = receipt["binaries"][name]["lock_sha256"]
                receipt["binaries"][name]["lock_sha256"] = "0" * 64
                with self.assertRaisesRegex(ValueError, "fixed guests"):
                    evidence.validate(self.directory, receipt, self.lock)
                receipt["binaries"][name]["lock_sha256"] = kept
        evidence.validate(self.directory, receipt, self.lock)

    def test_source_mutation_invalidates_success(self):
        with self.assertRaises(ValueError):
            self.run_build(mutate=True)
        receipt = self.receipt()
        self.assertEqual(receipt["exit"], 1)
        self.assertFalse(receipt["source_unchanged"])

    def test_license_identity_mismatch_rejected(self):
        for field, value in [
            ("license", "MIT"),
            ("source", "git+https://example.invalid"),
            ("version", "0.2.1"),
        ]:
            with self.subTest(field=field):
                self.setUp()
                self.metadata["packages"][1][field] = value
                with self.assertRaises(ValueError):
                    self.run_build()
                self.assertEqual(self.receipt()["exit"], 1)

    def test_incomplete_license_text_rejected(self):
        license_file = pathlib.Path(self.metadata["packages"][1]["manifest_path"]).with_name(
            "LICENSE.txt"
        )
        license_file.write_text("truncated")
        with self.assertRaisesRegex(ValueError, "full license text missing"):
            self.run_build()

    def test_lock_digest_mismatch_rejected(self):
        for name in ("aube", "ripgrep", "coreutils", "brush"):
            with self.subTest(name=name):
                self.setUp()
                self.lock[name]["lock_sha256"] = "0" * 64
                with self.assertRaisesRegex(ValueError, f"fixed {name} Cargo.lock mismatch"):
                    self.run_build()

    def test_ripgrep_source_mutation_invalidates_success(self):
        def hook(args):
            if "build" in args and "ripgrep" in args:
                (self.ripgrep / "Cargo.toml").write_text("changed")

        with self.assertRaises(ValueError):
            self.run_build(hook=hook)
        receipt = self.receipt()
        self.assertEqual(receipt["exit"], 1)
        self.assertFalse(receipt["source_unchanged"])

    def test_coreutils_source_mutation_invalidates_success(self):
        def hook(args):
            if "build" in args and "coreutils" in args:
                (self.coreutils / "Cargo.toml").write_text("changed")

        with self.assertRaises(ValueError):
            self.run_build(hook=hook)
        receipt = self.receipt()
        self.assertEqual(receipt["exit"], 1)
        self.assertFalse(receipt["source_unchanged"])

    def test_brush_source_mutation_invalidates_success(self):
        def hook(args):
            if "build" in args and "brush" in args:
                (self.brush / "Cargo.toml").write_text("changed")

        with self.assertRaises(ValueError):
            self.run_build(hook=hook)
        receipt = self.receipt()
        self.assertEqual(receipt["exit"], 1)
        self.assertFalse(receipt["source_unchanged"])

    def test_source_tree_that_is_not_the_fixed_one_stops_the_build(self):
        # The same Cargo.lock, and one other file that differs, is added or
        # is a link: a directory that is already there is checked too.
        def changed(source):
            (source / "Cargo.toml").write_text("changed")

        def added(source):
            (source / "build.rs").write_text("fn main() {}")

        def linked(source):
            (source / "Cargo.toml").unlink()
            (source / "Cargo.toml").symlink_to("Cargo.lock")

        for name, source in self.sources.items():
            for other in (changed, added, linked):
                with self.subTest(guest=name, other=other.__name__):
                    kept = {p: p.read_bytes() for p in source.iterdir()}
                    other(source)
                    with self.assertRaisesRegex(ValueError, f"fixed {name} source tree"):
                        self.run_build()
                    receipt = self.receipt()
                    self.assertEqual(receipt["exit"], 1)
                    self.assertEqual(receipt["audits"], {})
                    self.assertEqual(receipt["binaries"], {})
                    for path in source.iterdir():
                        path.unlink()
                    for path, data in kept.items():
                        path.write_bytes(data)
        receipt, _ = self.run_build()
        self.assertEqual(receipt["exit"], 0)

    def test_tree_digest_tells_files_links_and_names_apart(self):
        tree = self.directory / "tree"
        (tree / "a").mkdir(parents=True)
        (tree / "a/file").write_text("text")
        first = evidence.tree_digest(tree)
        self.assertEqual(first, evidence.tree_digest(tree))
        (tree / "a/file").rename(tree / "a/other")
        renamed = evidence.tree_digest(tree)
        (tree / "a/other").unlink()
        (tree / "a/other").symlink_to("text")
        linked = evidence.tree_digest(tree)
        (tree / "empty").mkdir()
        self.assertEqual(linked, evidence.tree_digest(tree))
        self.assertEqual(len({first, renamed, linked}), 3)

    def test_archive_with_more_than_the_fixed_revision_is_refused(self):
        revision = self.lock["aube"]["revision"]
        staged = self.directory / "staged"
        self.upstream.rename(staged)

        def urlretrieve(url, archive):
            with tarfile.open(archive, "w:gz") as tar:
                tar.add(staged, arcname=f"aube-{revision}")
                # A second name at the top, which would land beside the guests.
                tar.add(staged, arcname="ripgrep")

        ripgrep = evidence.snapshot(self.ripgrep)
        with (
            patch.object(builder.urllib.request, "urlretrieve", side_effect=urlretrieve),
            self.assertRaisesRegex(ValueError, "aube archive"),
        ):
            self.run_build()
        self.assertFalse(self.upstream.exists())
        self.assertEqual(evidence.snapshot(self.ripgrep), ripgrep)
        self.assertEqual(
            sorted(p.name for p in (self.directory / "source").iterdir()),
            ["brush", "coreutils", "ripgrep"],
        )

    def test_the_weekly_bump_gives_the_tree_digest_the_build_checks(self):
        spec = importlib.util.spec_from_file_location(
            "bump_pins_tests", HERE.parents[2] / "scripts/bump-pins.py"
        )
        bump = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bump)
        (self.upstream / "crates/deep").mkdir(parents=True)
        (self.upstream / "crates/deep/lib.rs").write_text("pub fn f() {}")
        (self.upstream / "crates/link").symlink_to("deep/lib.rs")
        (self.upstream / "crates/empty").mkdir()
        archive = self.directory / "aube.tar.gz"

        def packed():
            with tarfile.open(archive, "w:gz") as tar:
                tar.add(self.upstream, arcname="aube-0123")
            return bump.archive_tree(archive.read_bytes(), "aube-0123")

        digest, files = packed()
        self.assertEqual(digest, evidence.tree_digest(self.upstream))
        # And for the tree as the build unpacks it.
        unpacked = self.directory / "unpacked"
        with tarfile.open(archive) as tar:
            tar.extractall(unpacked, filter="data")
        self.assertEqual(digest, evidence.tree_digest(unpacked / "aube-0123"))
        # A tree counts each link by the very text it has, and the bump takes
        # no archive with a link whose text unpacking may write another way.
        (self.upstream / "crates/link").unlink()
        (self.upstream / "crates/link").symlink_to("./deep//lib.rs")
        self.assertNotEqual(digest, evidence.tree_digest(self.upstream))
        with self.assertRaisesRegex(SystemExit, "not normalized"):
            packed()
        (self.upstream / "crates/link").unlink()
        for odd in (self.upstream / "crates/two\nlines", self.upstream / "crates/to"):
            odd.symlink_to("deep" if odd.name != "to" else "two\nlines")
            with self.assertRaisesRegex(ValueError, "line break"):
                evidence.tree_digest(self.upstream)
            odd.unlink()
        self.assertEqual(files["Cargo.lock"], (self.upstream / "Cargo.lock").read_bytes())

    def test_archive_without_the_fixed_revision_is_refused(self):
        staged = self.directory / "staged"
        self.upstream.rename(staged)

        def urlretrieve(url, archive):
            with tarfile.open(archive, "w:gz") as tar:
                tar.add(staged, arcname="aube-renamed")

        with (
            patch.object(builder.urllib.request, "urlretrieve", side_effect=urlretrieve),
            self.assertRaisesRegex(ValueError, "aube archive does not hold exactly"),
        ):
            self.run_build()
        self.assertFalse(self.upstream.exists())

    def test_download_extracts_fixed_revision(self):
        revision = self.lock["aube"]["revision"]
        staged = self.directory / "staged"
        self.upstream.rename(staged)
        fetched = []

        def urlretrieve(url, archive):
            fetched.append(url)
            with tarfile.open(archive, "w:gz") as tar:
                tar.add(staged, arcname=f"aube-{revision}")

        with patch.object(builder.urllib.request, "urlretrieve", side_effect=urlretrieve):
            receipt, _ = self.run_build()
        self.assertEqual(fetched, [f"https://codeload.github.com/aubepkg/aube/tar.gz/{revision}"])
        self.assertEqual(receipt["exit"], 0)
        self.assertEqual(receipt["source_before"], evidence.snapshot(self.upstream))

    def test_root_policy_change_during_build_invalidates(self):
        root = self.directory / "root"
        root.mkdir()
        (root / "deny.toml").write_bytes((HERE.parents[2] / "deny.toml").read_bytes())

        def change_policy(args):
            if "build" in args:
                (root / "deny.toml").write_text("changed")

        with (
            patch.object(builder, "ROOT", root),
            self.assertRaisesRegex(ValueError, "guest build failed"),
        ):
            self.run_build(hook=change_policy)
        receipt = self.receipt()
        self.assertEqual(receipt["exit"], 1)
        self.assertEqual(receipt["error"], "root license policy changed during build")

    def test_source_snapshot_error_invalidates_success(self):
        with (
            patch.object(builder, "record_source_after", side_effect=OSError("unreadable source")),
            self.assertRaisesRegex(ValueError, "unreadable source"),
        ):
            self.run_build()
        receipt = self.receipt()
        self.assertEqual(receipt["exit"], 1)
        self.assertFalse(receipt["source_unchanged"])

    def test_every_audit_names_the_fetched_database(self):
        # The database is fetched once under the root policy, and each guest
        # is checked offline: no policy may name a database of its own.
        self.run_build()
        for config in [
            HERE.parents[2] / "deny.toml",
            self.directory / "aube-deny.toml",
            self.directory / "ripgrep-deny.toml",
            self.directory / "coreutils-deny.toml",
            self.directory / "brush-deny.toml",
        ]:
            advisories = tomllib.loads(config.read_text())["advisories"]
            self.assertNotIn("db-urls", advisories, config)
            self.assertNotIn("db-path", advisories, config)

    def test_advisory_db_fetch_is_tried_again(self):
        tries = []

        def hook(args):
            if args[-2:] == ["fetch", "db"]:
                tries.append(args)
                if len(tries) < 3:
                    raise subprocess.CalledProcessError(1, args)

        receipt, _ = self.run_build(hook=hook)
        self.assertEqual(len(tries), 3)
        self.assertEqual(receipt["exit"], 0)

    def test_advisory_db_fetch_fails_after_three_tries(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_build(failure="advisory-db-dependencies")
        receipt = self.receipt()
        self.assertEqual(receipt["exit"], 1)
        self.assertEqual(receipt["audits"], {})
        self.assertEqual(receipt["binaries"], {})

    def test_check_failure_is_not_tried_again(self):
        checks = []

        def hook(args):
            if args[-1] == "check" and "aube" in str(args):
                checks.append(args)
                raise subprocess.CalledProcessError(1, args)

        with self.assertRaises(subprocess.CalledProcessError):
            self.run_build(hook=hook)
        self.assertEqual(len(checks), 1)
        self.assertNotIn("aube", self.receipt()["audits"])

    def test_retried_logs_each_failed_attempt(self):
        log = self.directory / "fetch.log"
        with (
            patch.object(builder.time, "sleep") as sleep,
            self.assertRaises(subprocess.CalledProcessError),
        ):
            builder.retried([sys.executable, "-c", "raise SystemExit(3)"], self.directory, log)
        text = log.read_text()
        self.assertEqual(text.count("COMMAND "), 3)
        self.assertEqual(text.count("FAILED, attempt "), 2)
        self.assertEqual([c.args for c in sleep.call_args_list], [(30,), (60,)])

    def test_command_logs_and_propagates_failure(self):
        log = self.directory / "tool.log"
        builder.command([sys.executable, "-c", 'print("fixture output")'], self.directory, log)
        with self.assertRaises(subprocess.CalledProcessError):
            builder.command([sys.executable, "-c", "raise SystemExit(3)"], self.directory, log)
        text = log.read_text()
        self.assertEqual(text.count("COMMAND "), 2)
        self.assertIn("fixture output\n", text)


if __name__ == "__main__":
    unittest.main()
