"""Release evidence driver tests (the evidence and tag jobs of publish.yml). The GitHub API and the registries are
replaced by in-memory fakes; nothing reaches the network, and a passing test
is not evidence that any real run, tag or registry state exists."""

import base64
import http.client
import io
import itertools
import json
import re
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
import evidence as E  # noqa: E402
import policy  # noqa: E402

HEAD = "a" * 40
OTHER = "c" * 40
# Who merged to main, or dispatched a run by hand.
PERSON = "a-maintainer"
VERSION = policy.inventory(ROOT)["version"]


class FakeGitHub:
    def __init__(self, conclusion="success"):
        self.main = HEAD
        self.tags = []
        self.runs = []
        self.posts = []
        self.conclusion = conclusion
        # workflow -> its attempts in order, each (conclusion, jobs); a run
        # moves to its next attempt each time it is looked at again.
        self.attempts = {}
        self.notes = {}
        # Run id -> the reruns of its failed jobs asked through the API.
        self.reruns = {}
        self.ids = itertools.count(1)
        self.add("ci.yml", "push")

    def add(self, workflow, event, head=HEAD, status="queued", actor=PERSON):
        run = dict(
            id=next(self.ids),
            path=".github/workflows/" + workflow,
            head_sha=head,
            event=event,
            head_branch="main",
            status=status,
            conclusion=None,
            run_attempt=1,
            actor=dict(login=actor),
            repository=dict(full_name=policy.REPOSITORY),
            head_repository=dict(full_name=policy.REPOSITORY),
        )
        self.runs.append(run)
        return run

    def get(self, route):
        if route == "commits/main":
            return dict(sha=self.main)
        if route.startswith("git/matching-refs/tags/"):
            return [
                dict(ref="refs/tags/" + t)
                for t in self.tags
                if t.startswith(route.rsplit("/", 1)[1])
            ]
        match = re.fullmatch(
            r"actions/workflows/([^/]+)/runs\?head_sha=(\w+)&event=(\w+)&per_page=100", route
        )
        if match:
            rows = [
                r
                for r in self.runs
                if r["path"].endswith("/" + match[1])
                and r["head_sha"] == match[2]
                and r["event"] == match[3]
            ]
            return dict(total_count=len(rows), workflow_runs=[dict(r) for r in rows])
        match = re.fullmatch(
            r"actions/workflows/([^/]+)/runs\?branch=main&event=(\w+)&per_page=20", route
        )
        if match:
            rows = [
                r
                for r in self.runs
                if r["path"].endswith("/" + match[1]) and r["event"] == match[2]
            ]
            return dict(total_count=len(rows), workflow_runs=[dict(r) for r in rows])
        match = re.fullmatch(r"actions/runs/(\d+)", route)
        if match:
            run = next(r for r in self.runs if r["id"] == int(match[1]))
            plan = self.plan(run)
            # rerun-unacquired.yml reruns a run a person started by itself;
            # one the GITHUB_TOKEN started only when the API was asked to.
            if (
                run["status"] == "completed"
                and run["run_attempt"] < len(plan)
                and (
                    run["actor"]["login"] != E.TOKEN_ACTOR
                    or self.reruns.get(run["id"], 0) >= run["run_attempt"]
                )
            ):
                run["run_attempt"] += 1
            run.update(status="completed", conclusion=plan[run["run_attempt"] - 1][0])
            return dict(run)
        match = re.fullmatch(r"actions/runs/(\d+)/attempts/(\d+)/jobs\?per_page=100", route)
        if match:
            run = next(r for r in self.runs if r["id"] == int(match[1]))
            jobs = self.plan(run)[int(match[2]) - 1][1]
            return dict(total_count=len(jobs), jobs=jobs)
        match = re.fullmatch(r"check-runs/(\d+)/annotations", route)
        if match:
            return [dict(message=m) for m in self.notes.get(match[1], [])]
        raise AssertionError("unexpected route " + route)

    def plan(self, run):
        workflow = run["path"].rsplit("/", 1)[1]
        if workflow in self.attempts:
            return self.attempts[workflow]
        jobs = [] if self.conclusion == "success" else [ran(self.conclusion)]
        return [(self.conclusion, jobs)]

    def post(self, route, body):
        self.posts.append((route, body))
        rerun = re.fullmatch(r"actions/runs/(\d+)/rerun-failed-jobs", route)
        if rerun:
            run = next(r for r in self.runs if r["id"] == int(rerun[1]))
            assert run["status"] == "completed", "rerun of a run in progress"
            self.reruns[run["id"]] = self.reruns.get(run["id"], 0) + 1
            return
        workflow = re.fullmatch(r"actions/workflows/([^/]+)/dispatches", route)[1]
        self.add(workflow, "workflow_dispatch", head=self.main, actor=E.TOKEN_ACTOR)

    def dispatches(self):
        return [p for p in self.posts if p[0].endswith("/dispatches")]

    def rerun_posts(self):
        return [p for p in self.posts if p[0].endswith("/rerun-failed-jobs")]


NOT_ACQUIRED = "The job was not acquired by Runner of type hosted even after multiple attempts"


def ran(conclusion, name="test"):
    """A job that ran a step and ended so."""
    return dict(id=902, name=name, conclusion=conclusion, steps=[{}], runner_name="runner 1")


def untaken(name="wasm (macos-latest, safari)"):
    """A job no hosted runner took: cancelled, no step, no runner."""
    return dict(id=901, name=name, conclusion="cancelled", steps=[], runner_name="")


class Clock:
    def __init__(self):
        self.now = 0

    def sleep(self, seconds):
        self.now += seconds

    def __call__(self):
        return self.now


INVENTORY = policy.inventory(ROOT)
CHECKED = sorted(INVENTORY["order"] + [check.NPM_NAME, check.JSR_KEY])


def published(order):
    return dict(present=CHECKED, checked=CHECKED)


def never(name, version):
    return False


def produce(api, presence=published, present=never):
    clock = Clock()
    return E.produce(
        api, ROOT, HEAD, presence=presence, present=present, sleep=clock.sleep, clock=clock
    )


class Evidence(unittest.TestCase):
    def test_untagged_head_dispatches_each_run_once_then_is_ready(self):
        api = FakeGitHub()
        self.assertEqual(produce(api), dict(ready="true", version=VERSION, head=HEAD))
        self.assertEqual(
            [p[0] for p in api.posts],
            [
                f"actions/workflows/{w}/dispatches"
                for w in (
                    "macos-quality.yml",
                    "quality.yml",
                    "release-check.yml",
                    "release-acceptance.yml",
                )
            ],
        )
        self.assertEqual(api.posts[-1][1], dict(ref="main", inputs={}))
        self.assertTrue(all(p[1]["ref"] == "main" for p in api.posts))

    def test_tagged_version_does_nothing(self):
        api = FakeGitHub()
        api.tags.append("v" + VERSION)
        with self.assertRaisesRegex(E.Stop, "already tagged"):
            produce(api)
        self.assertEqual(api.posts, [])

    def test_a_longer_tag_with_the_same_prefix_is_not_the_version_tag(self):
        api = FakeGitHub()
        api.tags.append("v" + VERSION + "1")
        self.assertFalse(E.tag_exists(api, VERSION))

    def test_head_that_is_no_longer_main_does_nothing(self):
        api = FakeGitHub()
        api.main = OTHER
        with self.assertRaisesRegex(E.Stop, "no longer the main head"):
            produce(api)
        self.assertEqual(api.posts, [])

    def test_a_package_not_on_a_registry_yet_stops_before_any_dispatch(self):
        for present in (
            CHECKED[1:],
            [n for n in CHECKED if n != check.NPM_NAME],
            [n for n in CHECKED if n != check.JSR_KEY],
            [],
        ):
            with self.subTest(present=present):
                api = FakeGitHub()
                missing = sorted(set(CHECKED) - set(present))

                def some(order, present=present):
                    return dict(present=present, checked=CHECKED)

                with self.assertRaisesRegex(
                    ValueError, "not on a registry yet: " + re.escape(", ".join(missing)) + ";"
                ):
                    produce(api, some)
                self.assertEqual(api.posts, [])

    # A later head can finish a publication that stopped (0.15.0 stopped at JSR after
    # the crates and npm): it gets its own evidence, and its publish job only verifies
    # the versions already present.
    def test_version_already_partly_published_gets_evidence_of_this_head(self):
        api = FakeGitHub()

        def partly(name, version):
            return name != check.JSR_KEY

        stderr = io.StringIO()
        with redirect_stderr(stderr):
            self.assertEqual(
                produce(api, present=partly), dict(ready="true", version=VERSION, head=HEAD)
            )
        self.assertEqual(len(api.posts), 4)
        self.assertIn(
            VERSION
            + " already on a registry, to be verified, not uploaded: "
            + ", ".join(n for n in CHECKED if n != check.JSR_KEY),
            stderr.getvalue(),
        )

    def test_publishable_names_the_versions_already_present(self):
        self.assertEqual(
            E.publishable(INVENTORY, published, lambda name, version: name == check.NPM_NAME),
            [check.NPM_NAME],
        )
        self.assertEqual(E.publishable(INVENTORY, published, never), [])

    def test_publishable_checks_every_name_at_this_version(self):
        orders, asked = [], []
        E.publishable(
            INVENTORY,
            lambda order: orders.append(order) or published(order),
            lambda name, version: asked.append((name, version)) or False,
        )
        self.assertEqual(orders, [INVENTORY["order"]])
        self.assertEqual(asked, [(n, VERSION) for n in CHECKED])

    def test_version_present_asks_the_version_url(self):
        asked = []
        with patch.object(
            check, "registry_present", side_effect=lambda url: asked.append(url) or True
        ):
            self.assertTrue(E.version_present("paludarium-cpu", "0.2.0"))
            self.assertTrue(E.version_present(check.NPM_NAME, "0.2.0"))
            self.assertTrue(E.version_present(check.JSR_KEY, "0.2.0"))
        self.assertEqual(
            [
                check.CRATES_API + "paludarium-cpu/0.2.0",
                check.NPM_PACKAGE_URL + "/0.2.0",
                check.JSR_PACKAGE_URL + "/0.2.0_meta.json",
            ],
            [u.split("?uncached=")[0] for u in asked],
        )
        # The CDN in front of jsr.io keeps a version's metadata for a year.
        self.assertRegex(asked[2], r"\?uncached=[0-9]+$")

    def test_a_run_a_person_already_dispatched_is_reused(self):
        api = FakeGitHub()
        api.add("macos-quality.yml", "workflow_dispatch")
        produce(api)
        self.assertNotIn(
            "actions/workflows/macos-quality.yml/dispatches", [p[0] for p in api.posts]
        )
        self.assertEqual(len([r for r in api.runs if r["path"].endswith("/macos-quality.yml")]), 1)

    def test_two_runs_of_one_workflow_are_refused(self):
        api = FakeGitHub()
        api.add("quality.yml", "workflow_dispatch")
        api.add("quality.yml", "workflow_dispatch")
        with self.assertRaisesRegex(ValueError, "exactly one allowed"):
            produce(api)

    def test_failed_run_stops_without_acceptance_or_redispatch(self):
        api = FakeGitHub(conclusion="failure")
        with self.assertRaisesRegex(ValueError, "concluded failure; not dispatched again"):
            produce(api)
        self.assertNotIn(
            "actions/workflows/release-acceptance.yml/dispatches", [p[0] for p in api.posts]
        )
        self.assertEqual(len(api.posts), 3)

    # GitHub starts no workflow_run for a run the GITHUB_TOKEN started, as
    # the evidence's dispatches are (Publish run 49308895635 waited 15 minutes
    # for a rerun of its Full quality run that never came): the evidence
    # reruns those itself.
    def test_dispatched_runs_without_a_runner_are_rerun_here_and_the_latest_counts(self):
        for workflow in (*E.QUALITY, E.PRODUCER):
            with self.subTest(workflow):
                api = FakeGitHub()
                api.notes = {"901": [NOT_ACQUIRED]}
                api.attempts[workflow] = [
                    ("failure", [untaken()]),
                    ("cancelled", [untaken()]),
                    ("success", []),
                ]
                with redirect_stderr(io.StringIO()) as log:
                    self.assertEqual(produce(api)["ready"], "true")
                self.assertEqual(len(api.dispatches()), 4)
                run = next(r for r in api.runs if r["path"].endswith("/" + workflow))
                self.assertEqual(run["run_attempt"], 3)
                self.assertEqual(
                    api.rerun_posts(),
                    [(f"actions/runs/{run['id']:d}/rerun-failed-jobs", {})] * 2,
                )
                self.assertIn("no runner took it", log.getvalue())
                self.assertIn("rerun-unacquired.yml does not follow it", log.getvalue())

    # The CI push run, and a run of a followed workflow a person dispatched:
    # rerun-unacquired.yml reruns them, so the evidence only waits, and never
    # reruns them a second time.
    def test_runs_rerun_unacquired_follows_are_waited_for_not_rerun_twice(self):
        for workflow in ("ci.yml", "quality.yml", "macos-quality.yml"):
            with self.subTest(workflow):
                api = FakeGitHub()
                if workflow != "ci.yml":
                    api.add(workflow, "workflow_dispatch")
                api.notes = {"901": [NOT_ACQUIRED]}
                api.attempts[workflow] = [
                    ("failure", [untaken()]),
                    ("cancelled", [untaken()]),
                    ("success", []),
                ]
                with redirect_stderr(io.StringIO()) as log:
                    self.assertEqual(produce(api)["ready"], "true")
                self.assertEqual(api.rerun_posts(), [])
                self.assertEqual(len(api.dispatches()), 4 if workflow == "ci.yml" else 3)
                run = next(r for r in api.runs if r["path"].endswith("/" + workflow))
                self.assertEqual(run["run_attempt"], 3)
                self.assertNotIn("rerunning here", log.getvalue())

    # A workflow rerun-unacquired.yml does not follow, dispatched by a person.
    def test_a_person_dispatched_run_no_workflow_follows_is_rerun_here(self):
        api = FakeGitHub()
        own = api.add("release-check.yml", "workflow_dispatch")
        api.notes = {"901": [NOT_ACQUIRED]}
        api.attempts["release-check.yml"] = [("failure", [untaken()]), ("success", [])]
        with redirect_stderr(io.StringIO()):
            self.assertEqual(produce(api)["ready"], "true")
        self.assertEqual(api.rerun_posts(), [(f"actions/runs/{own['id']:d}/rerun-failed-jobs", {})])

    # A dispatch or rerun whose answer was lost stops the evidence at once:
    # it is not sent again, and nothing after it is dispatched.
    def test_a_lost_write_stops_the_evidence_without_sending_it_again(self):
        lost = "GitHub unreachable: POST {} (it may have taken effect; not sent again)"

        class Lossy(FakeGitHub):
            def __init__(self, lose):
                super().__init__()
                self.lose = lose

            def post(self, route, body):
                if route.endswith(self.lose):
                    self.posts.append((route, body))
                    raise ValueError(lost.format(route))
                super().post(route, body)

        dispatch = Lossy("/quality.yml/dispatches")
        with self.assertRaisesRegex(ValueError, "quality.yml/dispatches"):
            produce(dispatch)
        routes = [p[0] for p in dispatch.posts]
        self.assertEqual(routes.count("actions/workflows/quality.yml/dispatches"), 1)
        self.assertEqual(routes[-1], "actions/workflows/quality.yml/dispatches")

        rerun = Lossy("/rerun-failed-jobs")
        rerun.notes = {"901": [NOT_ACQUIRED]}
        rerun.attempts["release-check.yml"] = [("failure", [untaken()]), ("success", [])]
        with (
            redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(ValueError, "rerun-failed-jobs"),
        ):
            produce(rerun)
        self.assertEqual(len(rerun.rerun_posts()), 1)
        self.assertNotIn(
            "actions/workflows/release-acceptance.yml/dispatches", [p[0] for p in rerun.posts]
        )

    def test_followed_is_the_workflow_and_who_started_the_first_attempt(self):
        waiter = E.Waiter(None, HEAD)

        def run(workflow, actor):
            return dict(path=".github/workflows/" + workflow, actor=dict(login=actor))

        self.assertTrue(waiter.followed(run("ci.yml", PERSON)))
        self.assertTrue(waiter.followed(run("quality.yml", "aletheia-works-bot[bot]")))
        self.assertFalse(waiter.followed(run("quality.yml", E.TOKEN_ACTOR)))
        self.assertFalse(waiter.followed(run("ci.yml", E.TOKEN_ACTOR)))
        self.assertFalse(waiter.followed(run("release-check.yml", PERSON)))
        self.assertFalse(waiter.followed(run("release-acceptance.yml", PERSON)))
        self.assertFalse(waiter.followed(dict(path=".github/workflows/quality.yml")))

    def test_a_job_that_ran_a_step_fails_at_once_even_beside_one_no_runner_took(self):
        api = FakeGitHub()
        api.notes = {"901": [NOT_ACQUIRED]}
        api.attempts["quality.yml"] = [
            ("failure", [untaken(), ran("failure")]),
            ("success", []),
        ]
        with (
            redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(ValueError, "quality.yml: run 3 concluded failure"),
        ):
            produce(api)
        self.assertEqual(len(api.posts), 3)
        self.assertEqual(api.rerun_posts(), [])

    def test_a_cancelled_job_without_the_annotation_fails_at_once(self):
        api = FakeGitHub()
        api.notes = {"901": ["The operation was canceled."]}
        api.attempts["macos-quality.yml"] = [("cancelled", [untaken()]), ("success", [])]
        with (
            redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(ValueError, "concluded cancelled; not dispatched again"),
        ):
            produce(api)

    def test_the_third_attempt_without_a_runner_is_the_last(self):
        api = FakeGitHub()
        api.notes = {"901": [NOT_ACQUIRED]}
        api.attempts["quality.yml"] = [("failure", [untaken()])] * 3 + [("success", [])]
        with (
            redirect_stderr(io.StringIO()) as log,
            self.assertRaisesRegex(ValueError, "run 3 concluded failure"),
        ):
            produce(api)
        self.assertIn("already rerun 2 times", log.getvalue())
        self.assertEqual(len(api.rerun_posts()), 2)
        self.assertEqual(next(r for r in api.runs if r["id"] == 3)["run_attempt"], 3)

    def test_a_run_a_later_run_replaced_fails_at_once(self):
        api = FakeGitHub()
        api.notes = {"901": [NOT_ACQUIRED]}
        api.attempts["quality.yml"] = [("failure", [untaken()]), ("success", [])]
        # A dispatch for a newer head, after this one.
        api.add("quality.yml", "workflow_dispatch", head=OTHER)["id"] = 99
        with (
            redirect_stderr(io.StringIO()) as log,
            self.assertRaisesRegex(ValueError, "concluded failure; not dispatched again"),
        ):
            produce(api)
        self.assertIn("a later run of this branch exists", log.getvalue())

    def test_a_rerun_that_never_comes_is_refused(self):
        for workflow in ("ci.yml", "quality.yml"):
            with self.subTest(workflow):
                api = FakeGitHub()
                api.notes = {"901": [NOT_ACQUIRED]}
                api.attempts[workflow] = [("failure", [untaken()])]
                with (
                    redirect_stderr(io.StringIO()),
                    self.assertRaisesRegex(ValueError, "attempt 1 was not rerun"),
                ):
                    produce(api)
                # Asked once for the dispatched run, never for the CI run.
                self.assertEqual(len(api.rerun_posts()), int(workflow != "ci.yml"))

    WRITES = (
        ("actions/workflows/quality.yml/dispatches", dict(ref="main", inputs={})),
        ("actions/runs/7/rerun-failed-jobs", {}),
    )

    def post_failing_with(self, error, route, body):
        """The ValueError a POST ends with when every open raises `error`,
        and the requests it sent."""

        class Opener:
            def __init__(self):
                self.requests = []

            def open(self, request, timeout):
                self.requests.append(request)
                raise error

        opener = Opener()
        with (
            patch.object(policy.time, "sleep") as sleep,
            patch.object(E.time, "sleep", sleep),
            self.assertRaises(ValueError) as caught,
        ):
            E.GitHubApi("not-a-real-token", opener).post(route, body)
        sleep.assert_not_called()
        return str(caught.exception), opener.requests

    # A POST whose answer was lost may have taken effect: it stops with a
    # clear error and is never sent again.
    def test_an_unanswered_write_stops_without_a_traceback(self):
        for error in (
            http.client.RemoteDisconnected("closed"),
            urllib.error.URLError(TimeoutError("timed out")),
            urllib.error.URLError(ConnectionRefusedError("refused")),
            TimeoutError("timed out"),
            ConnectionResetError("reset"),
            http.client.IncompleteRead(b""),
            ssl.SSLError("bad record mac"),
            OSError("network is down"),
            http.client.BadStatusLine(""),
            http.client.LineTooLong("header line"),
        ):
            for route, body in self.WRITES:
                with self.subTest(error=repr(error), route=route):
                    message, requests = self.post_failing_with(error, route, body)
                    self.assertEqual(
                        message,
                        f"GitHub unreachable: POST {route} (it may have taken effect; not sent again)",
                    )
                    self.assertEqual([r.get_method() for r in requests], ["POST"])

    def test_a_refused_write_stops_with_its_status(self):
        for code in (403, 422, 500, 502):
            for route, body in self.WRITES:
                with self.subTest(code=code, route=route):
                    error = urllib.error.HTTPError(
                        "https://api.github.com/" + route, code, "no", {}, io.BytesIO(b"")
                    )
                    message, requests = self.post_failing_with(error, route, body)
                    self.assertEqual(message, f"GitHub request refused: {code:d} {route}")
                    self.assertEqual([r.get_method() for r in requests], ["POST"])
                    self.assertEqual(json.loads(requests[0].data), body)

    def test_run_that_never_appears_is_refused(self):
        api = FakeGitHub()
        api.runs.clear()
        with self.assertRaisesRegex(ValueError, "ci.yml: no push run"):
            produce(api)

    def test_main_moving_before_a_dispatch_is_refused(self):
        api = FakeGitHub()
        original = api.get

        def moving(route):
            if route.startswith("actions/workflows/quality.yml/"):
                api.main = OTHER
            return original(route)

        api.get = moving
        with self.assertRaisesRegex(ValueError, "main moved before dispatching quality.yml"):
            produce(api)

    def test_run_that_never_completes_is_refused(self):
        api = FakeGitHub()
        api.get = lambda route, original=api.get: (
            dict(original(route), status="in_progress")
            if route.startswith("actions/runs/")
            else original(route)
        )
        with self.assertRaisesRegex(ValueError, "did not complete in time"):
            produce(api)

    def test_main_writes_outputs_and_refuses_forks_and_other_refs(self):
        env = dict(
            GITHUB_REPOSITORY=policy.REPOSITORY, GITHUB_REF="refs/heads/main", GITHUB_SHA=HEAD
        )
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "out"
            api = FakeGitHub()
            api.tags.append("v" + VERSION)
            self.assertEqual(E.main(dict(env, GITHUB_OUTPUT=str(output)), api), dict(ready="false"))
            self.assertEqual(output.read_text(), "ready=false\n")
            clock = Clock()
            E.main(
                dict(env, GITHUB_OUTPUT=str(output)),
                FakeGitHub(),
                presence=published,
                present=never,
                sleep=clock.sleep,
                clock=clock,
            )
            self.assertEqual(
                output.read_text().splitlines()[1:],
                ["head=" + HEAD, "ready=true", "version=" + VERSION],
            )
        for bad in (
            dict(GITHUB_REPOSITORY="Marukome0743/paludarium"),
            dict(GITHUB_REF="refs/heads/other"),
            dict(GITHUB_SHA="x"),
        ):
            with self.assertRaises(ValueError):
                E.main(dict(env, **bad), FakeGitHub())


BODY = """Release Please calculated this version from Conventional Commits.
---


## [0.1.1](https://github.com/aletheia-works/paludarium/compare/v0.1.0...v0.1.1) (2026-10-20)


### Bug Fixes

* **harness:** run ignored encodings tests in the bounded child

---
This PR was generated with [Release Please](https://github.com/googleapis/release-please).
"""
FIRST = """Release Please calculated this version from Conventional Commits.
---


## 0.1.0 (2026-10-20)


### Features

* **wasm:** publish the npm package as @aletheia-works/paludarium-wasm

---
This PR was generated with [Release Please](https://github.com/googleapis/release-please).
"""
MERGE = "b" * 40
# The release PR's own commit, on top of the main commit Release Please
# listed last; the merge squashes it onto main.
PR_HEAD = "c" * 40


def release_pr(
    number=25,
    merged=True,
    login=E.RELEASE_BOT,
    repository=policy.REPOSITORY,
    labels=(E.PENDING,),
    merge=MERGE,
    body=BODY,
):
    return dict(
        number=number,
        merged_at="2026-10-20T11:47:24Z" if merged else None,
        user=dict(login=login),
        head=dict(ref=E.RELEASE_BRANCH, sha=PR_HEAD, repo=dict(full_name=repository)),
        labels=[dict(name=n) for n in labels],
        merge_commit_sha=merge,
        body=body,
    )


class FakePulls:
    """compare/PR_HEAD...HEAD lists `before` (commits main got before the
    merge that the PR did not list), the merge (unless not merged_in) and
    `commits` (those after it)."""

    def __init__(self, pulls, commits=(), ahead_by=None, before=(), merged_in=True):
        self.pulls, self.routes = pulls, []
        merge = ((MERGE, "chore(main): release 0.1.1 (#25)"),) if merged_in else ()
        self.commits = [
            dict(sha=sha, commit=dict(message=m)) for sha, m in (*before, *merge, *commits)
        ]
        self.ahead_by = len(self.commits) if ahead_by is None else ahead_by

    # NOTES_BRANCH's commits by date, and release-notes.md at each (None:
    # the commit has no such file).
    saved = (
        ("2026-10-20T10:00:00Z", "e" * 40, BODY),
        ("2026-10-21T10:00:00Z", "f" * 40, "## [0.1.2](x)\n"),
    )
    # The branch's pushes, newest first, as the activity API lists them.
    activity = ()

    def get(self, route):
        self.routes.append(route)
        if route.startswith("pulls?"):
            return self.pulls
        if route.startswith("commits?"):
            until = re.fullmatch(
                rf"commits\?sha={re.escape(E.NOTES_BRANCH)}&until=(\S+)&per_page=1", route
            )[1]
            return [dict(sha=sha) for at, sha, _ in reversed(self.saved) if at <= until][:1]
        if route.startswith("activity?"):
            self.assertRoute(
                route, f"activity?ref=refs/heads/{E.NOTES_BRANCH}&direction=desc&per_page=100"
            )
            return [dict(timestamp=at, after=after) for at, after in self.activity]
        if route.startswith("git/trees/"):
            text = self.text(route.removeprefix("git/trees/"))
            names = ["Cargo.toml"] + ([] if text is None else ["release-notes.md"])
            return dict(tree=[dict(path=n, type="blob") for n in names], truncated=False)
        if route.startswith("contents/"):
            text = self.text(re.fullmatch(r"contents/release-notes\.md\?ref=(\w+)", route)[1])
            return dict(
                type="file", encoding="base64", content=base64.b64encode(text.encode()).decode()
            )
        self.assertRoute(route, f"compare/{PR_HEAD}...{HEAD}")
        return dict(ahead_by=self.ahead_by, commits=self.commits)

    def text(self, ref):
        return next(text for _, sha, text in self.saved if sha == ref)

    @staticmethod
    def assertRoute(route, expected):
        if route != expected:
            raise AssertionError(f"unexpected route {route}")


URL = "https://github.com/" + policy.REPOSITORY
LATER = (
    ("1" * 40, "feat(kernel): add sync_file_range (#411)\n\nbody\n\nCo-authored-by: x"),
    ("2" * 40, "chore(deps): bump something (#412)"),
    ("3" * 40, "fix: keep the port (#413)"),
    ("4" * 40, "perf(cpu)!: run forms first"),
    ("5" * 40, "Merge branch 'x'"),
)


class ReleaseNotes(unittest.TestCase):
    def test_section_with_a_compare_link_stops_at_the_footer(self):
        self.assertEqual(
            E.release_notes(BODY, "0.1.1"),
            "### Bug Fixes\n\n* **harness:** run ignored encodings tests in the bounded child\n",
        )

    def test_first_release_section_without_a_link(self):
        self.assertEqual(
            E.release_notes(FIRST, "0.1.0"),
            "### Features\n\n* **wasm:** publish the npm package as @aletheia-works/paludarium-wasm\n",
        )

    def test_a_version_prefix_is_not_a_match(self):
        with self.assertRaisesRegex(ValueError, "0 sections for 0.1"):
            E.release_notes(BODY, "0.1")

    def test_missing_duplicate_or_empty_section_stops(self):
        with self.assertRaisesRegex(ValueError, "0 sections for 0.2.0"):
            E.release_notes(BODY, "0.2.0")
        with self.assertRaisesRegex(ValueError, "2 sections for 0.1.1"):
            E.release_notes(BODY + "\n## 0.1.1 (again)\n\n* x\n", "0.1.1")
        with self.assertRaisesRegex(ValueError, "section for 0.3.0 is empty"):
            E.release_notes("## [0.3.0](link) (date)\n\n\n---\nfooter\n", "0.3.0")

    def test_notes_from_the_merged_pending_release_pr(self):
        api = FakePulls(
            [
                release_pr(17, merged=False),
                release_pr(12, labels=("autorelease: tagged",), body=FIRST),
                release_pr(),
            ]
        )
        self.assertEqual(E.release_pr_notes(api, HEAD, "0.1.1"), E.release_notes(BODY, "0.1.1"))
        self.assertEqual(
            api.routes,
            [
                f"pulls?state=closed&base=main&head=aletheia-works:{E.RELEASE_BRANCH}&per_page=100",
                f"compare/{PR_HEAD}...{HEAD}",
            ],
        )

    def test_notes_too_large_for_the_body_come_from_the_notes_branch_at_the_merge(self):
        # #963's body, for 0.19.0: Release Please saved the notes instead.
        linked = (
            "This release is too large to preview in the pull request body. View the full "
            "release notes here: https://github.com/aletheia-works/paludarium/blob/"
            "release-please--branches--main--components--paludarium--release-notes/"
            "release-notes.md"
        )
        api = FakePulls([release_pr(body=linked)])
        self.assertEqual(E.release_pr_notes(api, HEAD, "0.1.1"), E.release_notes(BODY, "0.1.1"))
        self.assertEqual(
            api.routes[1:],
            [
                f"compare/{PR_HEAD}...{HEAD}",
                f"commits?sha={E.NOTES_BRANCH}&until=2026-10-20T11:47:24Z&per_page=1",
                "git/trees/" + "e" * 40,
                "contents/release-notes.md?ref=" + "e" * 40,
            ],
        )
        # The notes the branch had at the merge, not the next release's.
        api.saved = (("2026-10-20T10:00:00Z", "e" * 40, "## [0.1.2](x)\n"),)
        with self.assertRaisesRegex(ValueError, "0 sections for 0.1.1"):
            E.release_pr_notes(api, HEAD, "0.1.1")
        api.saved = ()
        with self.assertRaisesRegex(ValueError, "no commit before the release PR merged"):
            E.release_pr_notes(api, HEAD, "0.1.1")
        # Neither notes nor the link: stop, as before.
        bare = FakePulls([release_pr(body="Something else")])
        with self.assertRaisesRegex(ValueError, "0 sections for 0.1.1, and .* links to no"):
            E.release_pr_notes(bare, HEAD, "0.1.1")
        self.assertFalse(any(r.startswith(("commits?", "contents/")) for r in bare.routes))

    def test_notes_whose_write_failed_come_from_the_last_head_that_had_them(self):
        # 0.22.0 (#1537): Release Please saved the notes (fb59f86), then on a
        # later push reset the branch to main (fd89426) and its write of
        # release-notes.md timed out, so the branch had no such file when the
        # PR merged. The notes it saved last before the merge are used; a
        # head after the merge (the owner restoring the file) is not.
        linked = f"{E.TOO_LARGE} https://github.com/{policy.REPOSITORY}/blob/{E.NOTES_BRANCH}/release-notes.md"
        api = FakePulls([release_pr(body=linked)])
        api.saved = (
            ("2026-10-20T09:00:00Z", "1" * 40, "## [0.1.0](x)\n\n* older\n"),
            ("2026-10-20T10:00:00Z", "e" * 40, BODY),
            ("2026-10-20T11:00:00Z", "9" * 40, None),
            ("2026-10-21T10:00:00Z", "f" * 40, "## [0.1.1](x)\n\n* restored later\n"),
        )
        api.activity = (
            ("2026-10-21T10:00:00Z", "f" * 40),
            ("2026-10-20T11:00:00Z", "9" * 40),
            ("2026-10-20T10:00:00Z", "e" * 40),
            ("2026-10-20T09:59:59Z", "0" * 40),
            ("2026-10-20T09:00:00Z", "1" * 40),
        )
        self.assertEqual(E.release_pr_notes(api, HEAD, "0.1.1"), E.release_notes(BODY, "0.1.1"))
        self.assertEqual(
            api.routes[2:],
            [
                f"commits?sha={E.NOTES_BRANCH}&until=2026-10-20T11:47:24Z&per_page=1",
                "git/trees/" + "9" * 40,
                f"activity?ref=refs/heads/{E.NOTES_BRANCH}&direction=desc&per_page=100",
                "git/trees/" + "e" * 40,
                "contents/release-notes.md?ref=" + "e" * 40,
            ],
        )
        # No head before the merge had them: stop, naming the missing section.
        api.activity = api.activity[:2]
        with self.assertRaisesRegex(ValueError, "0 sections for 0.1.1"):
            E.release_pr_notes(api, HEAD, "0.1.1")

    def test_commits_main_got_before_the_merge_that_the_pr_missed_are_added(self):
        # Release Please could not update the PR while main moved on (its
        # notes run failed), so the merge brought commits the notes do not
        # list; one the notes do list is not listed twice.
        listed = "d" * 40
        notes_body = BODY.replace(
            "bounded child\n", f"bounded child ([ddddddd]({URL}/commit/{listed}))\n"
        )
        api = FakePulls(
            [release_pr(body=notes_body)],
            before=(
                (listed, "fix(harness): run ignored encodings tests in the bounded child"),
                ("8" * 40, "feat(net): take SO_MARK (#1871)"),
            ),
        )
        self.assertEqual(
            E.release_pr_notes(api, HEAD, "0.1.1"),
            "### Features\n\n"
            f"* **net:** take SO_MARK ([#1871]({URL}/issues/1871)) "
            f"([8888888]({URL}/commit/{'8' * 40}))\n\n\n"
            "### Bug Fixes\n\n"
            "* **harness:** run ignored encodings tests in the bounded child "
            f"([ddddddd]({URL}/commit/{listed}))\n",
        )

    def test_commits_after_the_release_pr_join_their_sections(self):
        # Main moved on after the release PR merged, so a later head is
        # released: its feat, fix and perf commits are listed as Release
        # Please lists them, and other types are left out.
        self.assertEqual(
            E.release_pr_notes(FakePulls([release_pr()], commits=LATER), HEAD, "0.1.1"),
            "### ⚠ BREAKING CHANGES\n\n* **cpu:** run forms first\n\n\n"
            "### Features\n\n"
            f"* **kernel:** add sync_file_range ([#411]({URL}/issues/411)) "
            f"([1111111]({URL}/commit/{'1' * 40}))\n\n\n"
            "### Bug Fixes\n\n"
            "* **harness:** run ignored encodings tests in the bounded child\n"
            f"* keep the port ([#413]({URL}/issues/413)) ([3333333]({URL}/commit/{'3' * 40}))\n\n\n"
            "### Performance Improvements\n\n"
            f"* **cpu:** run forms first ([4444444]({URL}/commit/{'4' * 40}))\n",
        )

    def test_later_commits_go_before_a_later_section(self):
        notes = "### Performance Improvements\n\n* **cpu:** a\n"
        self.assertEqual(
            E.with_later_commits(notes, FakePulls([], commits=LATER[2:3]).commits),
            f"### Bug Fixes\n\n* keep the port ([#413]({URL}/issues/413)) "
            f"([3333333]({URL}/commit/{'3' * 40}))\n\n\n"
            "### Performance Improvements\n\n* **cpu:** a\n",
        )
        hidden = FakePulls([], commits=LATER[1:2] + LATER[4:]).commits
        self.assertEqual(E.with_later_commits(notes, hidden), notes)

    def test_breaking_changes_come_first_with_their_note(self):
        # A footer gives the note; a breaking change of a hidden type is
        # listed only there; an existing breaking section is extended.
        commits = FakePulls(
            [],
            commits=(
                ("6" * 40, "fix(kernel): keep it\n\nBREAKING CHANGE: the old flag is gone"),
                ("7" * 40, "chore!: drop Python 3.14 (#420)"),
            ),
        ).commits
        notes = "### ⚠ BREAKING CHANGES\n\n* earlier\n\n\n### Features\n\n* a\n"
        self.assertEqual(
            E.with_later_commits(notes, commits),
            "### ⚠ BREAKING CHANGES\n\n* earlier\n* **kernel:** the old flag is gone\n"
            "* drop Python 3.14\n\n\n"
            "### Features\n\n* a\n\n\n"
            f"### Bug Fixes\n\n* **kernel:** keep it ([6666666]({URL}/commit/{'6' * 40}))\n",
        )

    def test_an_incomplete_list_of_later_commits_stops(self):
        for pulls in (
            FakePulls([release_pr()], commits=LATER, ahead_by=7),
            FakePulls([release_pr()], commits=LATER * 50),
        ):
            with self.assertRaisesRegex(ValueError, "after the release PR incomplete"):
                E.release_pr_notes(pulls, HEAD, "0.1.1")

    def test_only_the_bots_merged_pending_pr_from_this_repository_counts(self):
        for pr in (
            release_pr(merged=False),
            release_pr(login="someone"),
            release_pr(repository="fork/paludarium"),
            release_pr(labels=("autorelease: tagged",)),
        ):
            with self.assertRaisesRegex(ValueError, "0 merged release PRs are pending"):
                E.release_pr_notes(FakePulls([pr]), HEAD, "0.1.1")
        with self.assertRaisesRegex(ValueError, "2 merged release PRs are pending"):
            E.release_pr_notes(FakePulls([release_pr(), release_pr(26)]), HEAD, "0.1.1")

    def test_head_must_contain_the_release_merge_commit(self):
        with self.assertRaisesRegex(ValueError, "merge commit is not in"):
            E.release_pr_notes(FakePulls([release_pr()], merged_in=False), HEAD, "0.1.1")

    def test_paginated_listing_or_missing_section_stops(self):
        with self.assertRaisesRegex(ValueError, "paginated"):
            E.release_pr_notes(FakePulls([release_pr(n) for n in range(100)]), HEAD, "0.1.1")
        with self.assertRaisesRegex(ValueError, "0 sections for 0.2.0"):
            E.release_pr_notes(FakePulls([release_pr()]), HEAD, "0.2.0")
        with self.assertRaisesRegex(ValueError, "0 sections for 0.1.1"):
            E.release_pr_notes(FakePulls([release_pr(body=None)]), HEAD, "0.1.1")

    def test_command_line_refuses_a_bad_head_or_missing_token_before_any_request(self):
        import os
        import subprocess

        env = {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN")}
        for head, message in (("x", "invalid head"), (HEAD, "GitHub read token unavailable")):
            out = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(ROOT / "scripts/release/evidence.py"),
                    "notes",
                    "0.1.1",
                    head,
                ],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertNotEqual(out.returncode, 0)
            self.assertIn(message, out.stderr)
            self.assertEqual(out.stdout, "")


class EvidenceWorkflow(unittest.TestCase):
    def test_publish_workflow_publishes_first_and_tags_last(self):
        text = (ROOT / ".github/workflows/publish.yml").read_text()
        self.assertFalse((ROOT / ".github/workflows/release-evidence.yml").exists())
        actions = re.findall(r"uses:\s+([^\s#]+)", text)
        self.assertTrue(
            actions
            and all(re.fullmatch(r"[^@]+@[0-9a-f]{40}", a) or a.startswith("./") for a in actions)
        )
        trigger = text.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertIn("branches: [main]", trigger)
        self.assertNotIn("tags", trigger)
        parts = re.split(r"^  ([a-z]+):\n", text.split("\njobs:\n", 1)[1], flags=re.M)
        jobs = dict(zip(parts[1::2], parts[2::2], strict=True))
        self.assertEqual(list(jobs), ["evidence", "preflight", "packages", "publish", "tag"])
        self.assertIn("needs: evidence", jobs["preflight"])
        self.assertIn("needs: [evidence, preflight, packages]", jobs["publish"])
        self.assertIn("needs: [evidence, publish]", jobs["tag"])
        self.assertIn("environment: release", jobs["publish"])
        self.assertNotIn("id-token", jobs["tag"])
        self.assertIn("GH_TOKEN: ${{ github.token }}", jobs["tag"])
        self.assertEqual(text.count("persist-credentials: false"), 4)
        self.assertNotIn("RELEASE_AUTOMATION_ENABLED", text)
        self.assertNotIn("secrets.", text)
        self.assertIn('--target "$HEAD_SHA"', text)
        self.assertIn(
            'python -B scripts/release/evidence.py notes "$VERSION" "$HEAD_SHA" > target/release-notes.md',
            text,
        )
        self.assertFalse((ROOT / "CHANGELOG.md").exists())
        config = json.loads((ROOT / ".github/release-please-config.json").read_text())
        self.assertIs(config["packages"]["."]["skip-changelog"], True)
        self.assertNotIn("awk", text)
        self.assertNotIn("TRUSTED_PUBLISHERS_REGISTERED", text)
        self.assertEqual(check.validate(ROOT)["validated"], True)

    def test_the_dispatched_coverage_job_has_the_time_the_ci_one_has(self):
        # The same tests: #1105 gave ci.yml's 45 minutes, quality.yml's kept
        # 30, and 0.22.0's evidence stopped there three times (2026-12-21).
        def timeout(workflow, name):
            text = (ROOT / ".github/workflows" / workflow).read_text()
            job = re.search(rf"^  {name}:\n(.*?)(?=^  \S)", text, re.M | re.S)[1]
            return int(re.search(r"^    timeout-minutes: (\d+)$", job, re.M)[1])

        for name in ("coverage-parts", "coverage"):
            self.assertEqual(timeout("quality.yml", name), timeout("ci.yml", name))


if __name__ == "__main__":
    unittest.main()
