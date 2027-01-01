"""The approved guest exceptions cannot widen the root license policy."""

import copy
import hashlib
import pathlib
import sys
import tempfile
import tomllib
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from evidence import (
    ADVISORY_EXCEPTIONS,
    BRUSH_ADVISORY_EXCEPTIONS,
    BRUSH_LICENSE_EXCEPTIONS,
    BRUSH_LICENSE_SUFFIX,
    COREUTILS_ADVISORY_EXCEPTIONS,
    COREUTILS_LICENSE_EXCEPTIONS,
    COREUTILS_LICENSE_SUFFIX,
    LICENSE_EXCEPTIONS,
    LICENSE_SUFFIX,
    REGISTRY,
    RIPGREP_ADVISORY_EXCEPTIONS,
    ROOT_IGNORE,
    advisory_ignore,
    brush_policy,
    coreutils_policy,
    digest,
    guest_policy,
    json_source_lock,
    license_file_name,
    policy_receipt_valid,
    record_source_after,
    ripgrep_policy,
    snapshot,
)

# An advisory exception the user never approved.
OTHER_ADVISORY = {"id": "RUSTSEC-0000-0000", "crate": "x@1", "reason": "unapproved"}
# The smallest root policy a guest policy can be made from.
EMPTY = b"[advisories]\n" + ROOT_IGNORE


def policy(root, exceptions=LICENSE_EXCEPTIONS, advisories=ADVISORY_EXCEPTIONS):
    return guest_policy(root, exceptions, advisories)


def utils_policy(
    root, exceptions=COREUTILS_LICENSE_EXCEPTIONS, advisories=COREUTILS_ADVISORY_EXCEPTIONS
):
    return coreutils_policy(root, exceptions, advisories)


def ignored(advisories):
    """Each ignore entry as cargo-deny reads it: what it matches, and its reason."""
    return [
        (("id", a["id"]) if "id" in a else ("crate", a["crate"]), f"{a['crate']} {a['reason']}")
        for a in advisories
    ]


def parsed_ignores(config):
    return [
        (("id", e["id"]) if "id" in e else ("crate", e["crate"]), e["reason"])
        for e in tomllib.loads(config.decode())["advisories"]["ignore"]
    ]


class PolicyTests(unittest.TestCase):
    def test_exact_root_inheritance(self):
        rest = b'[licenses]\nallow = ["Apache-2.0"]\nconfidence-threshold = 0.93\n'
        root = b"[advisories]\nversion = 2\n" + ROOT_IGNORE + rest
        self.assertEqual(
            policy(root),
            b"[advisories]\nversion = 2\n"
            + advisory_ignore(ADVISORY_EXCEPTIONS)
            + rest
            + LICENSE_SUFFIX,
        )

    def test_source_lock_uses_approved_exceptions(self):
        lock = json_source_lock()
        self.assertEqual(lock["guest_license_exceptions"], LICENSE_EXCEPTIONS)
        self.assertEqual(lock["guest_advisory_exceptions"], ADVISORY_EXCEPTIONS)

    def test_suffix_is_parsed_as_the_exact_exceptions(self):
        config = tomllib.loads(policy(EMPTY).decode())
        self.assertEqual(config["licenses"]["exceptions"], LICENSE_EXCEPTIONS)
        self.assertEqual(config["advisories"]["unused-ignored-advisory"], "deny")
        self.assertEqual(parsed_ignores(policy(EMPTY)), ignored(ADVISORY_EXCEPTIONS))

    def test_an_entry_without_an_id_ignores_the_yanked_crate_version(self):
        yanked = {"crate": "y@0.1.0", "reason": "is yanked"}
        advisory = {"id": "RUSTSEC-0000-0001", "crate": "a@1.0.0", "reason": "fixed later"}
        self.assertEqual(
            advisory_ignore([advisory, yanked]),
            b'unused-ignored-advisory = "deny"\nignore = [\n'
            b'  { id = "RUSTSEC-0000-0001", reason = "a@1.0.0 fixed later" },\n'
            b'  { crate = "y@0.1.0", reason = "y@0.1.0 is yanked" },\n]\n',
        )

    def test_coreutils_policy_adds_only_its_exceptions(self):
        lock = json_source_lock()
        self.assertEqual(lock["coreutils_license_exceptions"], COREUTILS_LICENSE_EXCEPTIONS)
        self.assertEqual(lock["coreutils_advisory_exceptions"], COREUTILS_ADVISORY_EXCEPTIONS)
        config = utils_policy(EMPTY)
        self.assertEqual(
            config,
            b"[advisories]\n"
            + advisory_ignore(COREUTILS_ADVISORY_EXCEPTIONS)
            + COREUTILS_LICENSE_SUFFIX,
        )
        parsed = tomllib.loads(config.decode())
        self.assertEqual(parsed["licenses"]["exceptions"], COREUTILS_LICENSE_EXCEPTIONS)
        self.assertEqual(parsed_ignores(config), ignored(COREUTILS_ADVISORY_EXCEPTIONS))
        for advisories in (
            [*COREUTILS_ADVISORY_EXCEPTIONS, OTHER_ADVISORY],
            COREUTILS_ADVISORY_EXCEPTIONS[:-1],
        ):
            if advisories == COREUTILS_ADVISORY_EXCEPTIONS:
                continue
            with self.subTest(advisories=advisories), self.assertRaises(ValueError):
                utils_policy(EMPTY, advisories=advisories)
        for exceptions in (
            [],
            [{"crate": "notify@8.2.3", "allow": ["CC0-1.0"]}],
            [{"crate": "notify@8.2.2", "allow": ["CC0-1.0", "MIT"]}],
            [*COREUTILS_LICENSE_EXCEPTIONS, *LICENSE_EXCEPTIONS[:1]],
        ):
            with self.subTest(exceptions=exceptions), self.assertRaises(ValueError):
                utils_policy(EMPTY, exceptions)
        with self.assertRaises(ValueError):
            utils_policy(b"")

    def test_ripgrep_policy_adds_only_its_advisory_exceptions(self):
        lock = json_source_lock()
        self.assertEqual(lock["ripgrep_advisory_exceptions"], RIPGREP_ADVISORY_EXCEPTIONS)
        config = ripgrep_policy(EMPTY, RIPGREP_ADVISORY_EXCEPTIONS)
        self.assertEqual(config, b"[advisories]\n" + advisory_ignore(RIPGREP_ADVISORY_EXCEPTIONS))
        self.assertNotIn("licenses", tomllib.loads(config.decode()))
        self.assertEqual(parsed_ignores(config), ignored(RIPGREP_ADVISORY_EXCEPTIONS))
        for advisories in (
            [*RIPGREP_ADVISORY_EXCEPTIONS, OTHER_ADVISORY],
            RIPGREP_ADVISORY_EXCEPTIONS[:-1],
        ):
            if advisories == RIPGREP_ADVISORY_EXCEPTIONS:
                continue
            with self.subTest(advisories=advisories), self.assertRaises(ValueError):
                ripgrep_policy(EMPTY, advisories)
        with self.assertRaises(ValueError):
            ripgrep_policy(b"", RIPGREP_ADVISORY_EXCEPTIONS)

    def test_root_policy_lacking_one_empty_ignore_list_rejected(self):
        for root in (b"", EMPTY + EMPTY, b'[advisories]\nignore = ["RUSTSEC-0000-0000"]\n'):
            with self.assertRaises(ValueError):
                policy(root)

    def test_brush_policy_adds_only_its_exceptions(self):
        lock = json_source_lock()
        self.assertEqual(lock["brush_license_exceptions"], BRUSH_LICENSE_EXCEPTIONS)
        self.assertEqual(lock["brush_advisory_exceptions"], BRUSH_ADVISORY_EXCEPTIONS)
        config = brush_policy(EMPTY, BRUSH_LICENSE_EXCEPTIONS, BRUSH_ADVISORY_EXCEPTIONS)
        self.assertEqual(
            config,
            b"[advisories]\n" + advisory_ignore(BRUSH_ADVISORY_EXCEPTIONS) + BRUSH_LICENSE_SUFFIX,
        )
        parsed = tomllib.loads(config.decode())
        self.assertEqual(parsed["licenses"]["exceptions"], BRUSH_LICENSE_EXCEPTIONS)
        self.assertEqual(parsed_ignores(config), ignored(BRUSH_ADVISORY_EXCEPTIONS))
        # Each entry has a reason of its own.
        self.assertTrue(all(a["reason"] for a in BRUSH_ADVISORY_EXCEPTIONS))
        for advisories in (
            [*BRUSH_ADVISORY_EXCEPTIONS, OTHER_ADVISORY],
            BRUSH_ADVISORY_EXCEPTIONS[:-1],
            BRUSH_ADVISORY_EXCEPTIONS[1:],
        ):
            # Once a bump has dropped every entry, a shortened list is the
            # approved one.
            if advisories == BRUSH_ADVISORY_EXCEPTIONS:
                continue
            with self.subTest(advisories=advisories), self.assertRaises(ValueError):
                brush_policy(EMPTY, BRUSH_LICENSE_EXCEPTIONS, advisories)
        for exceptions in (
            [],
            BRUSH_LICENSE_EXCEPTIONS[:-1],
            [
                {**BRUSH_LICENSE_EXCEPTIONS[0], "crate": "notify@8.2.3"},
                *BRUSH_LICENSE_EXCEPTIONS[1:],
            ],
            [
                {**BRUSH_LICENSE_EXCEPTIONS[0], "allow": ["CC0-1.0", "MIT"]},
                *BRUSH_LICENSE_EXCEPTIONS[1:],
            ],
            [*BRUSH_LICENSE_EXCEPTIONS, *LICENSE_EXCEPTIONS[:1]],
        ):
            with self.subTest(exceptions=exceptions), self.assertRaises(ValueError):
                brush_policy(EMPTY, exceptions, BRUSH_ADVISORY_EXCEPTIONS)
        with self.assertRaises(ValueError):
            brush_policy(b"", BRUSH_LICENSE_EXCEPTIONS, BRUSH_ADVISORY_EXCEPTIONS)

    def test_other_advisory_exceptions_rejected(self):
        cases = [[*ADVISORY_EXCEPTIONS, OTHER_ADVISORY]]
        # A changed or missing entry, while there is one to change.
        if ADVISORY_EXCEPTIONS:
            *rest, last = ADVISORY_EXCEPTIONS
            cases += [
                rest,
                [*rest, {**last, "id": "RUSTSEC-0000-0000"}],
                [*rest, {**last, "crate": "other@0.0.0"}],
                [*rest, {**last, "reason": "other"}],
            ]
        for advisories in cases:
            with self.assertRaises(ValueError):
                policy(EMPTY, advisories=advisories)

    def changed(self, index, field, value):
        exceptions = copy.deepcopy(LICENSE_EXCEPTIONS)
        exceptions[index][field] = value
        with self.assertRaises(ValueError):
            policy(EMPTY, exceptions)

    def test_other_crate_rejected(self):
        self.changed(0, "crate", "other@1.0.10")

    def test_other_version_rejected(self):
        self.changed(0, "crate", "webpki-root-certs@1.0.9")
        self.changed(1, "crate", "option-ext@0.2.1")

    def test_extra_license_rejected(self):
        self.changed(0, "allow", ["CDLA-Permissive-2.0", "MIT"])
        self.changed(1, "allow", ["MPL-2.0", "GPL-3.0"])

    def test_missing_or_extra_exception_rejected(self):
        for exceptions in (
            LICENSE_EXCEPTIONS[:1],
            [*LICENSE_EXCEPTIONS, {"crate": "x@1", "allow": ["MIT"]}],
        ):
            with self.assertRaises(ValueError):
                policy(EMPTY, exceptions)

    def test_receipt_detects_policy_license_and_audit_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            root = EMPTY + b'[licenses]\nallow = ["Apache-2.0"]\n'
            config = directory / "aube-deny.toml"
            config.write_bytes(policy(root))
            (directory / "licenses").mkdir()
            licenses = {}
            for exception in LICENSE_EXCEPTIONS:
                license_file = directory / "licenses" / license_file_name(exception)
                license_file.write_bytes(b"complete test license fixture\n")
                licenses[exception["crate"]] = {"source": REGISTRY, "sha256": digest(license_file)}
            coreutils_config = directory / "coreutils-deny.toml"
            coreutils_config.write_bytes(utils_policy(root))
            coreutils_licenses = {}
            for exception in COREUTILS_LICENSE_EXCEPTIONS:
                license_file = directory / "licenses" / license_file_name(exception)
                license_file.write_bytes(b"complete test license fixture\n")
                coreutils_licenses[exception["crate"]] = {
                    "source": REGISTRY,
                    "sha256": digest(license_file),
                }
            brush_config = directory / "brush-deny.toml"
            brush_whole = brush_policy(root, BRUSH_LICENSE_EXCEPTIONS, BRUSH_ADVISORY_EXCEPTIONS)
            brush_config.write_bytes(brush_whole)
            brush_licenses = {}
            for exception in BRUSH_LICENSE_EXCEPTIONS:
                license_file = directory / "licenses" / license_file_name(exception)
                license_file.write_bytes(b"complete test license fixture\n")
                brush_licenses[exception["crate"]] = {
                    "source": REGISTRY,
                    "sha256": digest(license_file),
                }
            ripgrep_config = directory / "ripgrep-deny.toml"
            ripgrep_config.write_bytes(ripgrep_policy(root, RIPGREP_ADVISORY_EXCEPTIONS))
            receipt = {
                "audits": {"probe": 0, "aube": 0, "ripgrep": 0, "coreutils": 0, "brush": 0},
                "brush_license_policy": {
                    "exceptions": copy.deepcopy(BRUSH_LICENSE_EXCEPTIONS),
                    "advisories": copy.deepcopy(BRUSH_ADVISORY_EXCEPTIONS),
                    "guest_config_sha256": digest(brush_config),
                    "licenses": brush_licenses,
                },
                "ripgrep_advisory_policy": {
                    "advisories": copy.deepcopy(RIPGREP_ADVISORY_EXCEPTIONS),
                    "guest_config_sha256": digest(ripgrep_config),
                },
                "coreutils_license_policy": {
                    "exceptions": copy.deepcopy(COREUTILS_LICENSE_EXCEPTIONS),
                    "advisories": copy.deepcopy(COREUTILS_ADVISORY_EXCEPTIONS),
                    "guest_config_sha256": digest(coreutils_config),
                    "licenses": coreutils_licenses,
                },
                "license_policy": {
                    "exceptions": copy.deepcopy(LICENSE_EXCEPTIONS),
                    "advisories": copy.deepcopy(ADVISORY_EXCEPTIONS),
                    "root_config_sha256": hashlib.sha256(root).hexdigest(),
                    "guest_config_sha256": digest(config),
                    "licenses": licenses,
                },
            }
            policy_receipt_valid(directory, receipt, root)
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root + b"changed")
            mpl = directory / "licenses/option-ext-0.2.0-MPL-2.0.txt"
            mpl.write_bytes(b"truncated")
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            mpl.write_bytes(b"complete test license fixture\n")
            licenses["option-ext@0.2.0"]["source"] = "git+https://example.invalid"
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            licenses["option-ext@0.2.0"]["source"] = REGISTRY
            removed = licenses.pop("option-ext@0.2.0")
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            licenses["option-ext@0.2.0"] = removed
            config.write_bytes(root)
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            config.write_bytes(policy(root))
            receipt["license_policy"]["guest_config_sha256"] = "0" * 64
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            receipt["license_policy"]["guest_config_sha256"] = digest(config)
            receipt["license_policy"]["exceptions"] = LICENSE_EXCEPTIONS[:1]
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            receipt["license_policy"]["exceptions"] = copy.deepcopy(LICENSE_EXCEPTIONS)
            for advisories in (ADVISORY_EXCEPTIONS[:-1], [*ADVISORY_EXCEPTIONS, OTHER_ADVISORY]):
                if advisories == ADVISORY_EXCEPTIONS:
                    continue
                receipt["license_policy"]["advisories"] = advisories
                with self.assertRaises(ValueError):
                    policy_receipt_valid(directory, receipt, root)
            receipt["license_policy"]["advisories"] = copy.deepcopy(ADVISORY_EXCEPTIONS)
            policy_receipt_valid(directory, receipt, root)
            receipt["audits"]["aube"] = 4
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            receipt["audits"]["aube"] = 0
            coreutils = receipt["coreutils_license_policy"]
            coreutils_config.write_bytes(root)
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            coreutils_config.write_bytes(utils_policy(root))
            cc0 = directory / "licenses/notify-8.2.2-CC0-1.0.txt"
            cc0.write_bytes(b"truncated")
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            cc0.write_bytes(b"complete test license fixture\n")
            # brush keeps the same file, so a hash of one receipt alone tells
            # that each guest's own comparison is made.
            for guest in (coreutils, receipt["brush_license_policy"]):
                kept = guest["licenses"]["notify@8.2.2"]["sha256"]
                guest["licenses"]["notify@8.2.2"]["sha256"] = "0" * 64
                with self.assertRaises(ValueError):
                    policy_receipt_valid(directory, receipt, root)
                guest["licenses"]["notify@8.2.2"]["sha256"] = kept
            policy_receipt_valid(directory, receipt, root)
            coreutils["exceptions"] = []
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            coreutils["exceptions"] = copy.deepcopy(COREUTILS_LICENSE_EXCEPTIONS)
            coreutils["advisories"] = [*COREUTILS_ADVISORY_EXCEPTIONS, OTHER_ADVISORY]
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            coreutils["advisories"] = copy.deepcopy(COREUTILS_ADVISORY_EXCEPTIONS)
            coreutils["licenses"]["notify@8.2.2"]["source"] = "git+https://example.invalid"
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            coreutils["licenses"]["notify@8.2.2"]["source"] = REGISTRY
            policy_receipt_valid(directory, receipt, root)
            receipt["audits"]["coreutils"] = 4
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            receipt["audits"]["coreutils"] = 0
            ripgrep = receipt["ripgrep_advisory_policy"]
            ripgrep_config.write_bytes(root)
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            ripgrep_config.write_bytes(ripgrep_policy(root, RIPGREP_ADVISORY_EXCEPTIONS))
            ripgrep["advisories"] = [*RIPGREP_ADVISORY_EXCEPTIONS, OTHER_ADVISORY]
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            ripgrep["advisories"] = copy.deepcopy(RIPGREP_ADVISORY_EXCEPTIONS)
            ripgrep["guest_config_sha256"] = "0" * 64
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            ripgrep["guest_config_sha256"] = digest(ripgrep_config)
            policy_receipt_valid(directory, receipt, root)
            brush = receipt["brush_license_policy"]
            brush_config.write_bytes(root)
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            brush_config.write_bytes(brush_whole)
            wtfpl = directory / "licenses/terminfo-0.9.0-WTFPL.txt"
            wtfpl.write_bytes(b"truncated")
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            wtfpl.write_bytes(b"complete test license fixture\n")
            brush["exceptions"] = BRUSH_LICENSE_EXCEPTIONS[:-1]
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            brush["exceptions"] = copy.deepcopy(BRUSH_LICENSE_EXCEPTIONS)
            brush["advisories"] = [*BRUSH_ADVISORY_EXCEPTIONS, OTHER_ADVISORY]
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            brush["advisories"] = copy.deepcopy(BRUSH_ADVISORY_EXCEPTIONS)
            brush["licenses"]["terminfo@0.9.0"]["source"] = "git+https://example.invalid"
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            brush["licenses"]["terminfo@0.9.0"]["source"] = REGISTRY
            removed = brush["licenses"].pop("indent@0.1.1")
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            brush["licenses"]["indent@0.1.1"] = removed
            brush["guest_config_sha256"] = "0" * 64
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            brush["guest_config_sha256"] = digest(brush_config)
            policy_receipt_valid(directory, receipt, root)
            receipt["audits"]["brush"] = 4
            with self.assertRaises(ValueError):
                policy_receipt_valid(directory, receipt, root)
            receipt["audits"]["brush"] = 0
            policy_receipt_valid(directory, receipt, root)

    def test_failure_still_records_source_after(self):
        with tempfile.TemporaryDirectory() as temporary:
            upstream = pathlib.Path(temporary)
            (upstream / "Cargo.lock").write_bytes(b"fixed source")
            receipt = {"exit": 1, "source_before": snapshot(upstream)}
            record_source_after(upstream, receipt)
            self.assertEqual(receipt["source_before"], receipt["source_after"])
            self.assertTrue(receipt["source_unchanged"])
            self.assertEqual(receipt["exit"], 1)

    def test_changed_source_invalidates_success(self):
        with tempfile.TemporaryDirectory() as temporary:
            upstream = pathlib.Path(temporary)
            source = upstream / "Cargo.lock"
            source.write_bytes(b"original")
            receipt = {"exit": 0, "source_before": snapshot(upstream)}
            source.write_bytes(b"changed")
            record_source_after(upstream, receipt)
            self.assertFalse(receipt["source_unchanged"])
            self.assertEqual(receipt["exit"], 1)
            self.assertIn("source_error", receipt)


if __name__ == "__main__":
    unittest.main()
