import copy
import http.client
import io
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/release"))
import check  # noqa: E402
import policy  # noqa: E402

CANARY = {"RELEASE_OIDC_CRATES_IO_TOKEN": "canary-oidc-0001"}
# (canary values are test strings, never real tokens)


class Registry:
    """In-memory crates.io/npm/JSR package presence; never reaches the network."""

    def __init__(self, present=(), status=None, unreachable=False, linked=policy.REPOSITORY):
        self.present, self.status, self.unreachable, self.requests = (
            set(present),
            status,
            unreachable,
            [],
        )
        self.linked = linked

    def __call__(self, request, timeout):
        self.requests.append(request)
        url = request.full_url
        if self.unreachable:
            raise urllib.error.URLError("down")
        if self.status:
            raise urllib.error.HTTPError(url, self.status, "unavailable", {}, None)
        if url == check.JSR_PACKAGE_API:
            if check.JSR_KEY not in self.present:
                raise urllib.error.HTTPError(url, 404, "absent", {}, None)
            owner, _, name = (self.linked or "/").partition("/")
            repository = dict(owner=owner, name=name) if self.linked else None
            return io.BytesIO(json.dumps(dict(githubRepository=repository)).encode())
        name = check.NPM_NAME if url == check.NPM_PACKAGE_URL else url[len(check.CRATES_API) :]
        if name not in self.present:
            raise urllib.error.HTTPError(url, 404, "absent", {}, None)
        return io.BytesIO(b"{}")


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def run_child(self, code, timeout=5):
        """Run code; what a failure prints to the log is in self.log."""
        self.log = io.StringIO()
        with patch.object(sys, "stderr", self.log):
            return check.run_command(
                [sys.executable, "-B", "-c", code], self.root, self.root / "receipt", timeout
            )

    def test_success(self):
        r = self.run_child('print("ok")')
        check.require_success(r)
        self.assertEqual((self.root / "receipt/stdout.bin").read_bytes(), b"ok\n")

    def test_failure(self):
        r = self.run_child("raise SystemExit(7)")
        with self.assertRaises(ValueError):
            check.require_success(r)
        self.assertEqual(r["exit"], 7)

    def test_timeout(self):
        r = self.run_child('import time;print("partial",flush=True);time.sleep(10)', 0.05)
        self.assertTrue(r["timeout"])
        self.assertTrue(r["reaped"])
        self.assertTrue(r["cleanup"])
        with self.assertRaises(ValueError):
            check.require_success(r)

    def test_missing_tool(self):
        with patch.object(sys, "stderr", io.StringIO()) as log:
            r = check.run_command([str(self.root / "absent")], self.root, self.root / "receipt")
        self.assertIsNotNone(r["error"])
        self.assertIn("absent failed: exit None", log.getvalue())

    def test_shim_refused(self):
        with self.assertRaises(ValueError):
            check.run_command(["/example/shims/python"], self.root, self.root / "receipt")

    def test_incomplete_receipt(self):
        with self.assertRaises(ValueError):
            check.require_success(dict(exit=0, timeout=False, error=None, reaped=False))

    def test_source_changed(self):
        (self.root / "source").write_bytes(b"before")
        with self.assertRaises(ValueError):
            check.checked_command(
                [sys.executable, "-c", 'open("source","w").write("changed")'],
                self.root,
                self.root / "receipt",
                [Path("source")],
            )

    def test_source_unchanged(self):
        (self.root / "source").write_bytes(b"before")
        self.assertEqual(
            check.checked_command(
                [sys.executable, "-c", 'print("ok")'],
                self.root,
                self.root / "receipt",
                [Path("source")],
            )["exit"],
            0,
        )

    def test_unpublished(self):
        self.assertEqual(check.registry_state(404, {}, "1", "x")["state"], "UNPUBLISHED")

    def test_published(self):
        self.assertFalse(
            check.registry_state(200, dict(version="1", digest="x"), "1", "x")["upload_allowed"]
        )

    def test_query_unknown(self):
        with self.assertRaises(ValueError):
            check.registry_state(503, {}, "1", "x")

    def test_digest_mismatch(self):
        with self.assertRaises(ValueError):
            check.registry_state(200, dict(version="1", digest="other"), "1", "x")

    def test_version_mismatch(self):
        with self.assertRaises(ValueError):
            check.registry_state(200, dict(version="2", digest="x"), "1", "x")

    def test_bad_timeout(self):
        with self.assertRaises(ValueError):
            self.run_child("pass", 0)

    def test_secret_environment_not_dumped(self):
        env = dict(os.environ, SECRET_CANARY="never-log-this", RUSTFLAGS="")
        receipt = check.run_command(
            [sys.executable, "-c", "pass"], self.root, self.root / "receipt", env=env
        )
        self.assertEqual(receipt["tool_environment"]["RUSTFLAGS"], "")
        self.assertNotIn("never-log-this", (self.root / "receipt/receipt.json").read_text())

    # A decided version is no longer reported as outstanding.
    def test_validate_outstanding_follows_version(self):
        decided = check.validate(ROOT)
        self.assertEqual(decided["version"], policy.inventory(ROOT)["version"])
        self.assertNotEqual(decided["version"], "0.0.0")
        self.assertNotIn("release version", decided["outstanding"])
        self.assertIn("Trusted Publishers", decided["outstanding"])
        undecided = copy.deepcopy(policy.inventory(ROOT))
        undecided["version"] = "0.0.0"
        with patch.object(policy, "inventory", return_value=undecided):
            self.assertEqual(check.validate(ROOT)["outstanding"][0], "release version")

    # Trusted Publishing only: which package names already exist on their registry.
    def presence(self, registry):
        with patch.object(check.urllib.request, "urlopen", side_effect=registry):
            return check.registry_presence(policy.inventory(ROOT)["order"])

    def test_registry_presence_none(self):
        registry = Registry()
        result = self.presence(registry)
        order = policy.inventory(ROOT)["order"]
        self.assertEqual(
            result, dict(present=[], checked=sorted([*order, check.NPM_NAME, check.JSR_KEY]))
        )
        self.assertEqual(len(registry.requests), 14)
        self.assertTrue(
            all(
                r.get_method() == "GET" and r.get_header("User-agent") == check.REGISTRY_USER_AGENT
                for r in registry.requests
            )
        )
        self.assertEqual(
            sorted(r.full_url for r in registry.requests),
            sorted(
                [check.CRATES_API + n for n in order]
                + [check.NPM_PACKAGE_URL, check.JSR_PACKAGE_API]
            ),
        )

    def test_registry_name_present(self):
        for name in ("paludarium-types", "@aletheia-works/paludarium-wasm", check.JSR_KEY):
            with self.subTest(name):
                result = self.presence(Registry(present=[name]))
                self.assertEqual(result["present"], [name])
                self.assertEqual(len(result["checked"]), 14)
                self.assertIn(check.NPM_NAME, result["checked"])
                self.assertIn(check.JSR_KEY, result["checked"])

    def test_registry_presence_all(self):
        order = policy.inventory(ROOT)["order"]
        result = self.presence(Registry(present=[*order, check.NPM_NAME, check.JSR_KEY]))
        self.assertEqual(result["present"], result["checked"])
        self.assertEqual(len(result["present"]), 14)

    # Only a JSR package linked to this repository accepts the publish job's OIDC token.
    def test_jsr_package_linked_elsewhere_or_not_at_all_stops(self):
        for linked in (None, "someone/paludarium", "aletheia-works/vivarium"):
            with self.subTest(linked), self.assertRaisesRegex(ValueError, "not linked"):
                self.presence(Registry(present=[check.JSR_KEY], linked=linked))

    def test_registry_presence_unknown(self):
        registry = Registry(status=503)
        with (
            patch.object(policy.time, "sleep") as sleep,
            redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(ValueError, "503"),
        ):
            self.presence(registry)
        # The first name's query, tried again after each delay.
        self.assertEqual(len(registry.requests), len(policy.READ_RETRY_DELAYS) + 1)
        self.assertEqual(sleep.call_count, len(policy.READ_RETRY_DELAYS))
        registry = Registry(unreachable=True)
        with (
            patch.object(policy.time, "sleep") as sleep,
            self.assertRaisesRegex(ValueError, "unreachable"),
        ):
            self.presence(registry)
        # URLError("down") is neither a lost connection nor a timeout.
        self.assertEqual(len(registry.requests), 1)
        sleep.assert_not_called()

    def registry_answers(self, *answers):
        """urlopen answering each request with the next of answers, raised when
        an exception; the requested URLs."""
        answers, urls = list(answers), []

        def urlopen(request, timeout):
            urls.append(request.full_url)
            answer = answers.pop(0)
            if isinstance(answer, BaseException):
                raise answer
            return io.BytesIO(answer)

        return urlopen, urls

    def test_registry_reads_lost_to_the_connection_or_a_timeout_are_read_again(self):
        url = check.CRATES_API + "paludarium/0.1.0"
        for error in (
            http.client.RemoteDisconnected("closed"),
            TimeoutError("timed out"),
            urllib.error.URLError(ConnectionResetError(104, "reset")),
            urllib.error.HTTPError(url, 502, "bad gateway", {}, None),
            ssl.SSLEOFError("EOF occurred in violation of protocol"),
            OSError(101, "Network is unreachable"),
            http.client.BadStatusLine("HTTP/1.1 ???"),
            urllib.error.URLError(ssl.SSLEOFError("EOF occurred in violation of protocol")),
            urllib.error.URLError(socket.gaierror(-3, "Temporary failure in name resolution")),
        ):
            with self.subTest(error=repr(error)):
                urlopen, urls = self.registry_answers(error, b'{"version": {}}')
                with (
                    patch.object(check.urllib.request, "urlopen", side_effect=urlopen),
                    patch.object(policy.time, "sleep") as sleep,
                    redirect_stderr(io.StringIO()),
                ):
                    self.assertTrue(check.registry_present(url))
                self.assertEqual(urls, [url, url])
                sleep.assert_called_once_with(policy.READ_RETRY_DELAYS[0])
                urlopen, urls = self.registry_answers(error, b'{"version": {"num": "0.1.0"}}')
                with (
                    patch.object(check.urllib.request, "urlopen", side_effect=urlopen),
                    patch.object(policy.time, "sleep"),
                    redirect_stderr(io.StringIO()),
                ):
                    self.assertEqual(check.registry_version(url), {"version": {"num": "0.1.0"}})

    # 404 is the registry's answer that the version is not there yet.
    def test_a_registry_404_is_not_read_again(self):
        url = check.CRATES_API + "paludarium/0.1.0"
        absent = urllib.error.HTTPError(url, 404, "absent", {}, None)
        for query, wanted in ((check.registry_present, False), (check.registry_version, None)):
            with self.subTest(query.__name__):
                urlopen, urls = self.registry_answers(absent)
                with (
                    patch.object(check.urllib.request, "urlopen", side_effect=urlopen),
                    patch.object(policy.time, "sleep") as sleep,
                ):
                    self.assertEqual(query(url), wanted)
                self.assertEqual(urls, [url])
                sleep.assert_not_called()

    def test_a_registry_read_lost_on_every_try_is_unreachable(self):
        url = check.CRATES_API + "paludarium/0.1.0"
        lost = http.client.RemoteDisconnected("closed")
        for query, message in (
            (check.registry_version, "registry unreachable; version state unknown"),
            (check.registry_present, "registry unreachable; presence unknown"),
        ):
            with self.subTest(query.__name__):
                urlopen, urls = self.registry_answers(*[lost] * (len(policy.READ_RETRY_DELAYS) + 1))
                with (
                    patch.object(check.urllib.request, "urlopen", side_effect=urlopen),
                    patch.object(policy.time, "sleep"),
                    redirect_stderr(io.StringIO()),
                    self.assertRaisesRegex(ValueError, message),
                ):
                    query(url)
                self.assertEqual(len(urls), len(policy.READ_RETRY_DELAYS) + 1)

    # Lost on every try in a way the old list missed, or refused by a
    # certificate check, which is not tried again: still a ValueError.
    def test_every_registry_read_without_an_answer_is_unreachable(self):
        url = check.CRATES_API + "paludarium/0.1.0"
        tries = len(policy.READ_RETRY_DELAYS) + 1
        failed = ssl.SSLCertVerificationError(1, "certificate verify failed")
        for error, count in (
            (ssl.SSLError("bad record mac"), tries),
            (OSError(101, "Network is unreachable"), tries),
            (http.client.LineTooLong("header line"), tries),
            (urllib.error.URLError(failed), 1),
        ):
            for query, message in (
                (check.registry_json, "registry unreachable: "),
                (check.registry_present, "registry unreachable; presence unknown"),
                (check.registry_version, "registry unreachable; version state unknown"),
            ):
                with self.subTest(error=repr(error), query=query.__name__):
                    urlopen, urls = self.registry_answers(*[error] * tries)
                    with (
                        patch.object(check.urllib.request, "urlopen", side_effect=urlopen),
                        patch.object(policy.time, "sleep"),
                        redirect_stderr(io.StringIO()),
                        self.assertRaisesRegex(ValueError, message),
                    ):
                        query(url)
                    self.assertEqual(len(urls), count)

    def test_a_registry_json_read_lost_on_every_try_is_unreachable(self):
        url = check.NPM_PACKAGE_URL + "/0.1.0"
        lost = TimeoutError("timed out")
        urlopen, urls = self.registry_answers(*[lost] * (len(policy.READ_RETRY_DELAYS) + 1))
        with (
            patch.object(check.urllib.request, "urlopen", side_effect=urlopen),
            patch.object(policy.time, "sleep"),
            redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(ValueError, "registry unreachable: " + re.escape(url)),
        ):
            check.registry_json(url)
        self.assertEqual(len(urls), len(policy.READ_RETRY_DELAYS) + 1)
        # A 404 stays an HTTPError, which the publish loop reads as "absent".
        urlopen, urls = self.registry_answers(urllib.error.HTTPError(url, 404, "absent", {}, None))
        with (
            patch.object(check.urllib.request, "urlopen", side_effect=urlopen),
            self.assertRaises(urllib.error.HTTPError) as raised,
        ):
            check.registry_json(url)
        self.assertEqual(raised.exception.code, 404)
        self.assertEqual(urls, [url])

    def test_an_npm_tarball_read_lost_on_every_try_is_unreachable(self):
        url = check.NPM_TARBALL_URL.format("0.1.0")
        lost = http.client.RemoteDisconnected("closed")
        urlopen, urls = self.registry_answers(*[lost] * (len(policy.READ_RETRY_DELAYS) + 1))
        with (
            patch.object(check.urllib.request, "urlopen", side_effect=urlopen),
            patch.object(policy.time, "sleep"),
            redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(ValueError, "registry unreachable: " + re.escape(url)),
        ):
            check.published_npm_files("0.1.0", "sha512-x", self.root / "published.tgz")
        self.assertEqual(len(urls), len(policy.READ_RETRY_DELAYS) + 1)

    def test_each_try_of_a_jsr_read_asks_a_fresh_url(self):
        url = check.JSR_PACKAGE_URL + "/meta.json"
        urlopen, urls = self.registry_answers(TimeoutError("timed out"), b'{"versions": {}}')
        with (
            patch.object(check.urllib.request, "urlopen", side_effect=urlopen),
            patch.object(policy.time, "sleep"),
            patch.object(check.time, "time_ns", side_effect=[1, 2]),
            redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(check.registry_json(url, check.jsr_uncached), {"versions": {}})
        self.assertEqual(urls, [url + "?uncached=1", url + "?uncached=2"])

    def test_oidc_environments(self):
        env = dict(
            PATH="/bin",
            RELEASE_OIDC_CRATES_IO_TOKEN=CANARY["RELEASE_OIDC_CRATES_IO_TOKEN"],
            CARGO_REGISTRY_TOKEN="stale",
        )
        dry, cargo, npm, jsr = check.publication_environments(env)
        self.assertEqual(cargo["CARGO_REGISTRY_TOKEN"], CANARY["RELEASE_OIDC_CRATES_IO_TOKEN"])
        self.assertNotIn("RELEASE_OIDC_CRATES_IO_TOKEN", cargo)
        for e in (dry, npm, jsr):
            self.assertFalse(set(e) & {"CARGO_REGISTRY_TOKEN", "RELEASE_OIDC_CRATES_IO_TOKEN"})
            self.assertNotIn(CANARY["RELEASE_OIDC_CRATES_IO_TOKEN"], e.values())
        with self.assertRaisesRegex(ValueError, "OIDC token absent"):
            check.publication_environments(dict(PATH="/bin"))
        with self.assertRaisesRegex(ValueError, "OIDC token absent"):
            check.publication_environments(dict(PATH="/bin", RELEASE_OIDC_CRATES_IO_TOKEN=""))

    # Publish run 49308895635 lost why npm publish exited 1: the receipt kept
    # only the size and digest of its 1742 bytes of stderr.
    def failing(self, code, env=None, actions=None, output="receipt"):
        """Run code, which fails, with env; (receipt, what it printed)."""
        environ = {k: v for k, v in os.environ.items() if k != "GITHUB_ACTIONS"}
        if actions:
            environ["GITHUB_ACTIONS"] = "true"
        log = io.StringIO()
        with patch.dict(os.environ, environ, clear=True), patch.object(sys, "stderr", log):
            receipt = check.run_command(
                [sys.executable, "-B", "-c", code], self.root, self.root / output, 5, env
            )
        return receipt, log.getvalue()

    def test_failed_command_prints_the_end_of_its_output_without_secrets(self):
        jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvIn0.c2lnbmF0dXJl"
        npm = "npm_" + "A" * 36
        code = (
            "import os,sys;"
            "print('out ' + os.environ['NODE_AUTH_TOKEN']);"
            "sys.stderr.write('npm error 403 ' + os.environ['CARGO_REGISTRY_TOKEN']"
            f" + ' {jwt} {npm} canary-gh-0004\\n');"
            "raise SystemExit(1)"
        )
        env = dict(
            os.environ,
            CARGO_REGISTRY_TOKEN=CANARY["RELEASE_OIDC_CRATES_IO_TOKEN"],
            NODE_AUTH_TOKEN="canary-npm-0003",
        )
        # GH_TOKEN is only this process's, never the child's: still hidden.
        with patch.dict(os.environ, GH_TOKEN="canary-gh-0004"):
            receipt, log = self.failing(code, env)
        self.assertEqual(receipt["exit"], 1)
        secrets = (
            CANARY["RELEASE_OIDC_CRATES_IO_TOKEN"],
            "canary-npm-0003",
            "canary-gh-0004",
            jwt,
            npm,
        )
        self.assertIn("npm error 403 [redacted] [redacted] [redacted] [redacted]", log)
        self.assertIn("out [redacted]", log)
        self.assertIn("exit 1", log)
        self.assertFalse([v for v in secrets if v in log])
        for name in ("stdout", "stderr"):
            kept = (self.root / "receipt" / (name + ".redacted.log")).read_text()
            self.assertIn("[redacted]", kept)
            self.assertFalse([v for v in secrets if v in kept])
            # The raw stream, which the receipt's digest names, is untouched.
            raw = (self.root / "receipt" / (name + ".bin")).read_bytes()
            self.assertEqual(receipt["streams"][name]["sha256"], check.package.sha(raw))
        self.assertIn(
            CANARY["RELEASE_OIDC_CRATES_IO_TOKEN"].encode(),
            (self.root / "receipt/stderr.bin").read_bytes(),
        )

    def test_failed_command_prints_only_the_end_of_a_long_output(self):
        _, log = self.failing(
            "import sys;sys.stderr.write('x' * 20000 + 'END');raise SystemExit(2)"
        )
        self.assertIn(f"last {check.TAIL_BYTES:d} of 20003 bytes of stderr", log)
        self.assertIn("x" * (check.TAIL_BYTES - 3) + "END", log)
        self.assertNotIn("x" * (check.TAIL_BYTES - 2), log)

    # package.py's packed-missing check fails by design and reads its own
    # stderr: nothing in the log to take for a real failure.
    def test_a_failure_expected_prints_nothing_but_keeps_its_output(self):
        log = io.StringIO()
        with patch.object(sys, "stderr", log):
            r = check.run_command(
                [sys.executable, "-B", "-c", "import sys;sys.exit('ERR_MODULE_NOT_FOUND')"],
                self.root,
                self.root / "receipt",
                5,
                failure_expected=True,
            )
        self.assertEqual(r["exit"], 1)
        self.assertEqual(log.getvalue(), "")
        self.assertIn(b"ERR_MODULE_NOT_FOUND", (self.root / "receipt/stderr.bin").read_bytes())
        self.assertIn(
            b"ERR_MODULE_NOT_FOUND", (self.root / "receipt/stderr.redacted.log").read_bytes()
        )

    def test_only_the_check_meant_to_fail_is_quiet(self):
        text = (ROOT / "scripts/release/package.py").read_text()
        self.assertEqual(text.count("failure_expected=True"), 1)
        call = text[: text.index("failure_expected=True")].rsplit("check.run_command(", 1)[1]
        self.assertIn('out / "packed-missing"', call)

    def test_timed_out_command_prints_its_output(self):
        r = self.run_child('import time;print("partial",flush=True);time.sleep(10)', 0.05)
        self.assertTrue(r["timeout"])
        self.assertIn("timed out True", self.log.getvalue())
        self.assertIn("partial", self.log.getvalue())

    def test_successful_command_prints_nothing_and_keeps_a_redacted_copy(self):
        check.require_success(self.run_child('print("ok")'))
        self.assertEqual(self.log.getvalue(), "")
        self.assertEqual((self.root / "receipt/stdout.redacted.log").read_bytes(), b"ok\n")

    def test_tool_output_cannot_run_workflow_commands_on_actions(self):
        _, log = self.failing("print('::add-mask::x');raise SystemExit(1)", actions=True)
        lines = log.splitlines()
        stop = next(i for i, line in enumerate(lines) if line.startswith("::stop-commands::"))
        resume = "::" + lines[stop][len("::stop-commands::") :] + "::"
        self.assertLess(stop, lines.index("::add-mask::x"))
        self.assertLess(lines.index("::add-mask::x"), lines.index(resume))
        self.assertGreaterEqual(len(resume), 36)
        _, log = self.failing("raise SystemExit(1)", output="off-actions")
        self.assertNotIn("::stop-commands::", log)

    def test_secret_values(self):
        values = check.secret_values(
            dict(GH_TOKEN="canary-gh-0004", PATH="/usr/bin:/bin", NODE_AUTH_TOKEN="short"),
            dict(ACTIONS_ID_TOKEN_REQUEST_TOKEN="canary-id-0005-longer", HOME="/home/runner"),
        )
        self.assertEqual(values, ["canary-id-0005-longer", "canary-gh-0004"])
        self.assertEqual(check.secret_values(dict(GIT_AUTHOR_NAME="A Maintainer")), [])
        self.assertEqual(
            check.secret_values(dict(HTTP_AUTHORIZATION="Bearer canary-hz-0007")),
            ["Bearer canary-hz-0007"],
        )
        self.assertEqual(
            check.secret_values(dict(OAUTH_VALUE="canary-oa-0006")), ["canary-oa-0006"]
        )
        self.assertEqual(
            check.redact(b"a canary-gh-0004b cio" + b"x" * 32, ["canary-gh-0004"]),
            b"a [redacted]b [redacted]",
        )

    def test_publish_job_keeps_only_redacted_output(self):
        text = (ROOT / ".github/workflows/publish.yml").read_text()
        kept = text.split("name: publication-progress-attempt-", 1)[1].split(
            "if-no-files-found", 1
        )[0]
        self.assertIn("target/release-evidence/publish-*/*.redacted.log", kept)
        self.assertIn("target/release-evidence/dry-*/*.redacted.log", kept)
        self.assertNotIn(".bin", kept)

    def test_upload_tokens_not_in_receipt(self):
        env = dict(
            os.environ,
            CARGO_REGISTRY_TOKEN=CANARY["RELEASE_OIDC_CRATES_IO_TOKEN"],
            NODE_AUTH_TOKEN="canary-npm-0003",
        )
        check.run_command([sys.executable, "-c", "pass"], self.root, self.root / "receipt", env=env)
        text = (self.root / "receipt/receipt.json").read_text()
        self.assertFalse(
            [v for v in (CANARY["RELEASE_OIDC_CRATES_IO_TOKEN"], "canary-npm-0003") if v in text]
        )

    def test_release_workflow_secret_scope(self):
        text = (ROOT / ".github/workflows/publish.yml").read_text()
        publish = text.split("\n  publish:\n", 1)[1]
        # Trusted Publishing only: no stored registry token, owner variable or authentication mode output.
        self.assertEqual(re.findall(r"secrets\.(\w+)", text), [])
        self.assertNotIn("RELEASE_FIRST_", text)
        self.assertIn("    environment: release\n", publish)
        for name in (
            "RELEASE_CRATES_IO_OWNERS",
            "RELEASE_NPM_MAINTAINERS",
            "steps.authorize.outputs",
            "NODE_AUTH_TOKEN:",
        ):
            self.assertNotIn(name, text)
        step = publish.split("      - name: Temporary crates.io OIDC token", 1)[1].split(
            "\n      - ", 1
        )[0]
        self.assertIn("        id: crates\n", step)
        self.assertIn("uses: rust-lang/crates-io-auth-action@", step)
        self.assertNotRegex(step, r"\n\s+if:")
        self.assertIn("RELEASE_OIDC_CRATES_IO_TOKEN: ${{ steps.crates.outputs.token }}", publish)
        for name in ("publish.yml", "release-acceptance.yml", "release-check.yml"):
            self.assertNotRegex(
                (ROOT / ".github/workflows" / name).read_text(), r"(?i)echo[^\n]*(token|secret)"
            )

    # Allow-listed child environments.
    def job_environment(self):
        return dict(
            PATH="/bin",
            HOME="/home/runner",
            CI="true",
            GITHUB_ACTIONS="true",
            GH_TOKEN="canary-gh-0004",
            GITHUB_TOKEN="canary-gh-0005",
            ACTIONS_ID_TOKEN_REQUEST_URL="https://oidc.example.invalid",
            ACTIONS_ID_TOKEN_REQUEST_TOKEN="canary-oidc-request-0006",
            GITHUB_REPOSITORY=policy.REPOSITORY,
            GITHUB_SHA="a" * 40,
            GITHUB_WORKFLOW_REF=policy.REPOSITORY
            + "/.github/workflows/publish.yml@refs/tags/v0.1.0",
            RUNNER_ENVIRONMENT="github-hosted",
            NPM_CONFIG_USERCONFIG="/tmp/.npmrc",
            RUSTC="/toolchain/rustc",
            UNRELATED_SECRET="canary-other-0007",
            PALUDARIUM_RELEASE_NPM="/npm-cli.js",
            PALUDARIUM_RELEASE_DENO="/deno",
        )

    def test_cargo_children_get_no_github_or_oidc_request_variables(self):
        dry, cargo, _, _ = check.publication_environments(
            dict(
                self.job_environment(),
                RELEASE_OIDC_CRATES_IO_TOKEN=CANARY["RELEASE_OIDC_CRATES_IO_TOKEN"],
            )
        )
        for env in (dry, cargo):
            self.assertFalse([k for k in env if k.startswith(("GH_", "GITHUB_", "ACTIONS_"))])
            self.assertNotIn("UNRELATED_SECRET", env)
            self.assertLessEqual(set(env), set(check.CARGO_ENVIRONMENT) | {"CARGO_REGISTRY_TOKEN"})
        self.assertEqual((dry["PATH"], dry["RUSTC"]), ("/bin", "/toolchain/rustc"))
        self.assertNotIn("CARGO_REGISTRY_TOKEN", dry)

    def test_npm_child_gets_only_provenance_variables(self):
        npm = check.publication_environments(
            dict(
                self.job_environment(),
                RELEASE_OIDC_CRATES_IO_TOKEN=CANARY["RELEASE_OIDC_CRATES_IO_TOKEN"],
                NODE_AUTH_TOKEN="XXXXX-XXXXX-XXXXX-XXXXX",
            )
        )[2]
        self.assertLessEqual(set(npm), set(check.NPM_ENVIRONMENT))
        for name in (
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
            "GITHUB_WORKFLOW_REF",
            "GITHUB_SHA",
            "RUNNER_ENVIRONMENT",
            "NPM_CONFIG_USERCONFIG",
            "CI",
        ):
            self.assertIn(name, npm)
        for name in (
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "UNRELATED_SECRET",
            "RUSTC",
            "PALUDARIUM_RELEASE_NPM",
            "CARGO_REGISTRY_TOKEN",
            "RELEASE_OIDC_CRATES_IO_TOKEN",
        ):
            self.assertNotIn(name, npm)
        self.assertEqual(npm["NODE_AUTH_TOKEN"], "XXXXX-XXXXX-XXXXX-XXXXX")

    def test_jsr_child_gets_only_oidc_and_provenance_variables(self):
        jsr = check.publication_environments(
            dict(
                self.job_environment(),
                RELEASE_OIDC_CRATES_IO_TOKEN=CANARY["RELEASE_OIDC_CRATES_IO_TOKEN"],
                NODE_AUTH_TOKEN="XXXXX-XXXXX-XXXXX-XXXXX",
            )
        )[3]
        self.assertLessEqual(set(jsr), set(check.JSR_ENVIRONMENT))
        for name in (
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
            "GITHUB_ACTIONS",
            "GITHUB_REPOSITORY",
            "GITHUB_WORKFLOW_REF",
            "GITHUB_SHA",
            "RUNNER_ENVIRONMENT",
            "CI",
        ):
            self.assertIn(name, jsr)
        for name in (
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "UNRELATED_SECRET",
            "RUSTC",
            "NPM_CONFIG_USERCONFIG",
            "NODE_AUTH_TOKEN",
            "PALUDARIUM_RELEASE_DENO",
            "CARGO_REGISTRY_TOKEN",
            "RELEASE_OIDC_CRATES_IO_TOKEN",
        ):
            self.assertNotIn(name, jsr)


if __name__ == "__main__":
    unittest.main()
