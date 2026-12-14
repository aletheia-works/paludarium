"""Non-publishing release checks and bounded, retained command evidence."""

import argparse
import base64
import contextlib
import hashlib
import http.client
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import package
import policy

ROOT = Path(__file__).resolve().parents[2]
# Environment names whose values are secrets (GH_TOKEN, CARGO_REGISTRY_TOKEN,
# RELEASE_OIDC_CRATES_IO_TOKEN, ACTIONS_ID_TOKEN_REQUEST_TOKEN, NODE_AUTH_TOKEN
# and the like): such a value of this process's or the child's environment
# never reaches a log line or a redacted copy of a command's output.
# AUTH, but not AUTHOR (GIT_AUTHOR_NAME is no secret); AUTHORIZATION is.
SECRET_NAME = re.compile(
    r"TOKEN|SECRET|PASSWORD|PASSPHRASE|CREDENTIAL|PRIVATE|AUTH(?!OR(?!IZ))|_KEY$", re.I
)
# A shorter value (setup-node's placeholder is longer) would hide ordinary text.
SHORTEST_SECRET = 8
# Tokens a tool gets at run time rather than from its environment: the OIDC
# ID token (a JWT) npm and deno request, and npm, crates.io and GitHub tokens.
SECRET_PATTERN = re.compile(
    rb"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"
    rb"|npm_[A-Za-z0-9]{20,}|cio[A-Za-z0-9]{20,}"
    rb"|gh[opsur]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
)
REDACTED = b"[redacted]"
# How much of the end of each stream a failed command prints to the log.
TAIL_BYTES = 8192


def secret_values(*environments):
    """The secret values of these environments, longest first, so that a secret
    that contains another is replaced whole."""
    found = {
        value
        for environment in environments
        for name, value in environment.items()
        if SECRET_NAME.search(name) and len(value) >= SHORTEST_SECRET
    }
    return sorted(found, key=len, reverse=True)


def redact(raw, values):
    """raw with each of the values and each token SECRET_PATTERN matches
    replaced by REDACTED."""
    for value in values:
        raw = raw.replace(value.encode(), REDACTED)
    return SECRET_PATTERN.sub(REDACTED, raw)


def report_failure(output, receipt, outputs):
    """Print the end of a failed command's redacted stderr and stdout to the
    log, as the receipt keeps only their sizes and digests. On GitHub Actions
    the tool's text cannot run workflow commands (`::add-mask::` and so on)."""
    print(
        "{}: {} failed: exit {}, timed out {}, error {}".format(
            output,
            Path(receipt["argv"][0]).name,
            receipt["exit"],
            receipt["timeout"],
            receipt["error"],
        ),
        file=sys.stderr,
    )
    resume = None
    if os.environ.get("GITHUB_ACTIONS") == "true":
        resume = secrets.token_hex(16)
        print("::stop-commands::" + resume, file=sys.stderr)
    for name in ("stderr", "stdout"):
        raw = outputs[name]
        tail = raw[-TAIL_BYTES:]
        print(
            f"--- last {len(tail):d} of {len(raw):d} bytes of {name} (redacted) ---",
            file=sys.stderr,
        )
        print(tail.decode(errors="replace"), file=sys.stderr)
    if resume:
        print("::" + resume + "::", file=sys.stderr)
    sys.stderr.flush()


def snapshot(root, paths):
    return {str(p): package.sha((root / p).read_bytes()) for p in paths}


def run_command(argv, cwd, output, timeout=120, env=None, failure_expected=False):
    """Run argv with its output in output/, and return its receipt. A failure
    prints the end of its redacted output to the log, unless failure_expected:
    a check whose command is meant to fail reads that output itself."""
    policy.require(
        isinstance(argv, list) and bool(argv) and all(isinstance(v, str) for v in argv),
        "invalid argv",
    )
    policy.require(
        Path(argv[0]).is_absolute() and "/shims/" not in argv[0], "actual tool path required"
    )
    policy.require(0 < timeout <= 900, "invalid timeout")
    output = Path(output)
    output.mkdir()
    started = time.monotonic()
    proc = None
    timed_out = False
    cleanup = []
    error = None
    with (output / "stdout.bin").open("xb") as stdout, (output / "stderr.bin").open("xb") as stderr:
        try:
            proc = subprocess.Popen(
                argv, cwd=cwd, env=env, stdout=stdout, stderr=stderr, start_new_session=True
            )
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=5)
                cleanup.append("owned process group terminated and reaped")
        except OSError as e:
            error = str(e)
    selected = env if env is not None else os.environ
    values = secret_values(os.environ, selected)
    streams, redacted = {}, {}
    for name in ("stdout", "stderr"):
        p = output / (name + ".bin")
        raw = p.read_bytes()
        streams[name] = dict(bytes=len(raw), sha256=package.sha(raw))
        # The copy the publish job keeps in its artifact; the .bin files,
        # which the digests name, stay on the runner.
        redacted[name] = redact(raw, values)
        (output / (name + ".redacted.log")).write_bytes(redacted[name])
    receipt = dict(
        argv=argv,
        cwd=str(Path(cwd).resolve()),
        exit=proc.returncode if proc else None,
        timeout=timed_out,
        error=error,
        reaped=proc is None or proc.poll() is not None,
        seconds=time.monotonic() - started,
        cleanup=cleanup,
        streams=streams,
        tool_sha256=package.sha(Path(argv[0]).read_bytes()) if Path(argv[0]).is_file() else None,
    )
    receipt["tool_environment"] = {
        k: selected[k]
        for k in (
            "RUSTC",
            "RUSTDOC",
            "RUSTUP_TOOLCHAIN",
            "RUSTFLAGS",
            "CARGO_HOME",
            "PALUDARIUM_TEST_NODE",
            "PALUDARIUM_RELEASE_NPM",
            "PALUDARIUM_RELEASE_DENO",
        )
        if k in selected
    }
    receipt["compiler_inputs"] = {
        k: dict(path=selected[k], sha256=package.sha(Path(selected[k]).read_bytes()))
        for k in ("RUSTC", "RUSTDOC")
        if k in selected and Path(selected[k]).is_file()
    }
    with (output / "receipt.json").open("x") as f:
        json.dump(receipt, f, indent=2)
    if not succeeded(receipt) and not failure_expected:
        report_failure(output, receipt, redacted)
    return receipt


def succeeded(receipt):
    return (
        receipt["exit"] == 0
        and receipt["timeout"] is False
        and receipt["error"] is None
        and receipt["reaped"] is True
    )


def require_success(receipt):
    policy.require(succeeded(receipt), "command failed/incomplete")


def checked_command(argv, cwd, output, paths, timeout=120, env=None):
    before = snapshot(Path(cwd), paths)
    receipt = run_command(argv, cwd, output, timeout, env)
    after = snapshot(Path(cwd), paths)
    with (Path(output) / "inputs.json").open("x") as f:
        json.dump(dict(before=before, after=after), f, indent=2)
    policy.require(before == after, "command changed protected inputs")
    require_success(receipt)
    return receipt


def registry_state(status, body, version, digest):
    if status == 404:
        return dict(state="UNPUBLISHED", upload_allowed=False)
    policy.require(status == 200, "registry query failed; publication status unknown")
    policy.require(
        isinstance(body, dict) and body.get("version") == version,
        "registry returned different version",
    )
    policy.require(body.get("digest") == digest, "existing version digest mismatch")
    # A yanked version never counts as the published release.
    policy.require(body.get("yanked") is not True, "existing version is yanked")
    return dict(state="PUBLISHED_MATCH", upload_allowed=False)


def publish_sequence(state, inventory, upload, verify):
    """Adapter boundary tested with mocks; CLI never invokes upload."""
    eligible = policy.release_gate(state, inventory)
    completed = []
    for name in eligible["order"] + ["@aletheia-works/paludarium-wasm"]:
        result = upload(name, eligible["version"])
        policy.require(result.get("published") is True, "upload failed; later uploads stopped")
        completed.append(name)
        policy.require(verify(name, result) is True, "post-publication digest/provenance mismatch")
    return completed


def validate(root):
    inv = policy.inventory(root)
    for row in inv["packages"].values():
        policy.require(
            bool(row["description"]) and bool(row["repository"]) and bool(row["readme"]),
            "public metadata incomplete: " + row["name"],
        )
    policy.require(
        all(row["publish"] is False for row in inv["private"].values()),
        "private package is publishable",
    )
    for name in ["release-check.yml", "publish.yml"]:
        text = (root / ".github/workflows" / name).read_text()
        policy.require(
            "persist-credentials: false" in text and "timeout-minutes:" in text,
            "workflow isolation/timeout absent",
        )
        import re

        actions = re.findall(r"uses:\s+([^\s#]+)", text)
        policy.require(
            bool(actions)
            and all(a.startswith("./") or re.fullmatch(r"[^@]+@[0-9a-f]{40}", a) for a in actions),
            "unpinned workflow action",
        )
    outstanding = ["Trusted Publishers", "release environment", "same-head acceptance evidence"]
    if inv["version"] == "0.0.0":
        outstanding.insert(0, "release version")
    return dict(
        validated=True,
        version=inv["version"],
        crates=len(policy.PUBLIC),
        publish_eligible=False,
        outstanding=outstanding,
    )


def rustup_toolchains():
    """The toolchains rustup installed: RUSTUP_HOME when set (CI uses a job-local one), else ~/.rustup."""
    return Path(os.environ.get("RUSTUP_HOME") or Path.home() / ".rustup") / "toolchains"


REGISTRY_USER_AGENT = "paludarium-release (https://github.com/aletheia-works/paludarium)"
CRATES_API = "https://crates.io/api/v1/crates/"
NPM_NAME = "@aletheia-works/paludarium-wasm"
NPM_PACKAGE_URL = "https://registry.npmjs.org/%40aletheia-works%2Fpaludarium-wasm"
NPM_TARBALL_URL = NPM_PACKAGE_URL + "/-/paludarium-wasm-{}.tgz"
# The package check builds in target/release-evidence/package-<time_ns>/, and the
# Wasm keeps the dependency paths under it (panic locations, debug info).
BUILD_DIRECTORY = re.compile(rb"target/release-evidence/package-[0-9]{1,20}/")
# The same name on JSR; this key keeps it apart from the npm package in records.
JSR_KEY = "jsr:" + NPM_NAME
JSR_PACKAGE_API = "https://api.jsr.io/scopes/aletheia-works/packages/paludarium-wasm"
JSR_PACKAGE_URL = "https://jsr.io/@aletheia-works/paludarium-wasm"


def jsr_uncached(url):
    """url with a query no cache has seen. The CDN in front of jsr.io keeps a
    <version>_meta.json for a year (max-age=31536000), so a deleted version still
    answered 200 from it; the query reaches jsr.io itself."""
    return url + "?uncached=" + str(time.time_ns())


CARGO_TOKEN_NAMES = ("CARGO_REGISTRY_TOKEN", "RELEASE_OIDC_CRATES_IO_TOKEN")
# Each publication child gets only the variables it needs (allow-list).
COMMON_ENVIRONMENT = (
    "PATH",
    "HOME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "TZ",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "no_proxy",
)
# cargo never gets GH_TOKEN, GITHUB_TOKEN or ACTIONS_ID_TOKEN_REQUEST_*.
CARGO_ENVIRONMENT = (
    *COMMON_ENVIRONMENT,
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "RUSTC",
    "RUSTDOC",
    "RUSTFLAGS",
    "CARGO_TERM_COLOR",
)
# npm publish --provenance on GitHub Actions: ci detection, the OIDC request for
# provenance signing and Trusted Publishing, and the GitHub context the provenance
# statement names. NPM_CONFIG_USERCONFIG/NODE_AUTH_TOKEN are setup-node's .npmrc
# and its placeholder; Trusted Publishing needs no token.
NPM_ENVIRONMENT = (
    *COMMON_ENVIRONMENT,
    "CI",
    "GITHUB_ACTIONS",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "GITHUB_SERVER_URL",
    "GITHUB_REPOSITORY",
    "GITHUB_REPOSITORY_ID",
    "GITHUB_REPOSITORY_OWNER_ID",
    "GITHUB_WORKFLOW_REF",
    "GITHUB_EVENT_NAME",
    "GITHUB_REF",
    "GITHUB_SHA",
    "GITHUB_RUN_ID",
    "GITHUB_RUN_ATTEMPT",
    "RUNNER_ENVIRONMENT",
    "NPM_CONFIG_USERCONFIG",
    "NODE_AUTH_TOKEN",
)
# deno publish on GitHub Actions: the OIDC request JSR exchanges for a publish
# token, and what cli/tools/publish/provenance.rs of denoland/deno reads for
# the provenance statement. DENO_DIR is the job-local cache.
JSR_ENVIRONMENT = (
    *COMMON_ENVIRONMENT,
    "CI",
    "GITHUB_ACTIONS",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "GITHUB_SERVER_URL",
    "GITHUB_REPOSITORY",
    "GITHUB_REPOSITORY_ID",
    "GITHUB_REPOSITORY_OWNER_ID",
    "GITHUB_WORKFLOW_REF",
    "GITHUB_EVENT_NAME",
    "GITHUB_REF",
    "GITHUB_SHA",
    "GITHUB_RUN_ID",
    "GITHUB_RUN_ATTEMPT",
    "RUNNER_ENVIRONMENT",
    "DENO_DIR",
    "DENO_NO_UPDATE_CHECK",
)


def registry_request(url):
    return urllib.request.Request(
        url, headers={"User-Agent": REGISTRY_USER_AGENT, "Accept": "application/json"}
    )


# What a read raises when it never got an answer: a failure still transient
# after the last try (policy.transient), or a URLError that is never tried
# again, such as a DNS or TLS failure. An HTTPError, also a URLError, is an
# answer and is told apart first.
UNREACHABLE = (urllib.error.URLError, ConnectionError, TimeoutError, http.client.IncompleteRead)


def registry_read(url, limit, timeout=30, fresh=None):
    """The body of a registry GET, at most limit bytes. A lost connection, a
    timeout or a 5xx is tried again (policy.read_with_retries); a 404, the
    answer that the version is not there yet, and any other answer are not.
    Uploads (cargo, npm and deno publish) never come here. fresh, when given,
    makes the URL of each try (jsr_uncached)."""

    def read():
        with urllib.request.urlopen(
            registry_request(fresh(url) if fresh else url), timeout=timeout
        ) as response:
            return response.read(limit)

    return policy.read_with_retries(read, "registry " + url)


# The largest registry answer read as JSON: a version's metadata, a JSR
# package's version list.
REGISTRY_JSON_LIMIT = 16 * 1024 * 1024


def registry_json(url, fresh=None):
    """The parsed body of a registry GET. An HTTPError (a 404 included) is
    raised as it is; no answer at all ends as ValueError("registry
    unreachable"), as in registry_present and registry_version."""
    try:
        raw = registry_read(url, REGISTRY_JSON_LIMIT, fresh=fresh)
    except urllib.error.HTTPError:
        raise
    except UNREACHABLE as error:
        raise ValueError("registry unreachable: " + url) from error
    return json.loads(raw)


def registry_present(url):
    """True/False for 200/404; any other answer leaves presence unknown and stops."""
    try:
        registry_read(url, 1)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return False
        raise ValueError(
            f"registry query failed; presence unknown: {error.code:d} {url}"
        ) from error
    except UNREACHABLE as error:
        raise ValueError("registry unreachable; presence unknown: " + url) from error
    return True


def registry_version(url):
    """Parsed body for 200 ({} when unparseable), None for 404; any other answer stops."""
    try:
        raw = registry_read(url, REGISTRY_JSON_LIMIT)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise ValueError(
            f"registry query failed; version state unknown: {error.code:d} {url}"
        ) from error
    except UNREACHABLE as error:
        raise ValueError("registry unreachable; version state unknown: " + url) from error
    try:
        body = json.loads(raw)
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def jsr_linked():
    """True when the JSR package exists; it must then be linked to this repository,
    which is what lets the publish job's OIDC token publish it."""
    body = registry_version(JSR_PACKAGE_API)
    if body is None:
        return False
    repository = body.get("githubRepository") or {}
    policy.require(
        "{}/{}".format(repository.get("owner"), repository.get("name")) == policy.REPOSITORY,
        "JSR package is not linked to " + policy.REPOSITORY + " (docs/release.md)",
    )
    return True


def registry_presence(order):
    """Which of the twelve crate names, @aletheia-works/paludarium-wasm and its JSR
    package exist on their registry."""
    urls = {name: CRATES_API + name for name in order}
    urls[NPM_NAME] = NPM_PACKAGE_URL
    present = [name for name, url in sorted(urls.items()) if registry_present(url)]
    if jsr_linked():
        present.append(JSR_KEY)
    return dict(present=sorted(present), checked=sorted([*urls, JSR_KEY]))


def npm_integrity(raw):
    return "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()


def allowed(environ, names, **extra):
    return dict({k: environ[k] for k in names if k in environ}, **extra)


def publication_environments(environ):
    """(dry-run, cargo upload, npm upload, JSR upload) child environments, built from
    allow-lists. Only the cargo upload gets the short-lived crates.io OIDC token; npm
    and JSR use their own OIDC exchange and dry runs get none. Values never enter
    results, receipts or
    progress records (receipts keep only whitelisted non-secret keys)."""
    oidc = environ.get("RELEASE_OIDC_CRATES_IO_TOKEN", "")
    policy.require(bool(oidc), "crates.io OIDC token absent")
    return (
        allowed(environ, CARGO_ENVIRONMENT),
        allowed(environ, CARGO_ENVIRONMENT, CARGO_REGISTRY_TOKEN=oidc),
        allowed(environ, NPM_ENVIRONMENT),
        allowed(environ, JSR_ENVIRONMENT),
    )


def github(route):
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    policy.require(bool(token), "GitHub read token unavailable")
    request = urllib.request.Request(
        "https://api.github.com/repos/" + policy.REPOSITORY + "/" + route,
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )

    def read():
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)

    try:
        return policy.read_with_retries(read, "GitHub " + route)
    except urllib.error.HTTPError as error:
        raise ValueError("GitHub evidence unavailable: " + str(error.code)) from error
    except (
        urllib.error.URLError,
        ConnectionError,
        TimeoutError,
        http.client.IncompleteRead,
    ) as error:
        # As acceptance.GitHubApi says it, once the retries are spent.
        raise ValueError("GitHub unreachable: " + route) from error


def preflight(root):
    inv = policy.inventory(root)
    version = inv["version"]
    policy.require(
        os.environ.get("GITHUB_REPOSITORY") == policy.REPOSITORY,
        "publishing from fork is forbidden",
    )
    policy.require(version != "0.0.0", "release version not decided")
    # Publish first, tag last: the release runs on main, and its tag must not exist yet.
    policy.require(
        os.environ.get("GITHUB_REF") == "refs/heads/main", "publication runs only on main"
    )
    refs = github("git/matching-refs/tags/v" + version)
    policy.require(
        not any(r.get("ref") == "refs/tags/v" + version for r in refs),
        "v" + version + " is already tagged",
    )
    head = os.environ["GITHUB_SHA"]
    commit = github("commits/" + head)
    policy.require(
        commit["sha"] == head and commit["commit"]["verification"]["verified"] is True,
        "unsigned head",
    )
    compare = github("compare/" + head + "...main")
    policy.require(
        compare["base_commit"]["sha"] == head and compare["status"] in ("ahead", "identical"),
        "head not reachable from main",
    )
    environment = github("environments/release")
    policy.protected_environment(environment)
    return dict(preflight=True, head=head, version=version, environment=environment)


def authorize(root, evidence):
    policy.require(
        os.environ.get("GITHUB_ACTIONS") == "true", "publication authorization is CI-only"
    )
    pre = preflight(root)
    policy.require(
        evidence is not None and evidence.is_file(),
        "same-head acceptance evidence artifact missing",
    )
    state = json.loads(evidence.read_bytes())
    head = pre["head"]
    state.update(
        repository=policy.REPOSITORY,
        tag="v" + pre["version"],
        commit=github("commits/" + head),
        main_compare=github("compare/" + head + "...main"),
        environment=pre["environment"],
    )
    for row in state.get("quality", []):
        actual = github("actions/runs/" + str(row["id"]))
        policy.require(
            actual["head_sha"] == row["head_sha"]
            and actual["repository"]["full_name"] == row["repository"]
            and actual["status"] == row["status"]
            and actual["conclusion"] == row["conclusion"],
            "official quality run differs",
        )
    return policy.release_gate(state, policy.inventory(root))


def fetch_acceptance(root):
    """Only an official successful, same-head acceptance artifact is eligible."""
    import io
    import zipfile

    head = os.environ["GITHUB_SHA"]
    runs = github("actions/runs?head_sha=" + head + "&status=success&per_page=100")
    policy.require(
        runs.get("total_count", 0) <= 100,
        "acceptance run pagination required; refusing incomplete listing",
    )
    candidates = []
    for run in runs["workflow_runs"]:
        if run["head_sha"] != head or run["repository"]["full_name"] != policy.REPOSITORY:
            continue
        catalog = github("actions/runs/" + str(run["id"]) + "/artifacts?per_page=100")
        policy.require(catalog["total_count"] <= 100, "artifact pagination required")
        candidates.extend(
            a
            for a in catalog["artifacts"]
            if a["name"] == "release-acceptance" and not a["expired"]
        )
    policy.require(
        len(candidates) == 1, "same-head reviewed release-acceptance artifact absent/ambiguous"
    )
    artifact = candidates[0]
    policy.require(artifact["workflow_run"]["head_sha"] == head, "acceptance artifact wrong source")
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    request = urllib.request.Request(
        artifact["archive_download_url"], headers={"Accept": "application/vnd.github+json"}
    )
    # GitHub answers with a redirect to a pre-signed storage URL that rejects any
    # Authorization header, so the token goes to the API request only.
    request.add_unredirected_header("Authorization", "Bearer " + token)

    def read():
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read(64 * 1024 * 1024 + 1)

    try:
        raw = policy.read_with_retries(read, "GitHub acceptance artifact")
    except urllib.error.HTTPError as error:
        raise ValueError("GitHub evidence unavailable: " + str(error.code)) from error
    except UNREACHABLE as error:
        raise ValueError("GitHub unreachable: acceptance artifact") from error
    policy.require(
        len(raw) <= 64 * 1024 * 1024 and artifact["digest"] == "sha256:" + package.sha(raw),
        "official acceptance ZIP digest differs",
    )
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        policy.require(
            archive.namelist() == ["release-evidence.json"], "acceptance archive population differs"
        )
        data = json.loads(archive.read("release-evidence.json"))
    policy.require(data["head"] == head, "acceptance document wrong head")
    return data


UPLOAD_VISIBLE_SECONDS = 15 * 60
UPLOAD_POLL_SECONDS = 15


def published_npm_files(version, integrity, path):
    """The files of the npm tarball of this version on the registry, which must have the
    registry's integrity."""
    url = NPM_TARBALL_URL.format(version)
    try:
        raw = registry_read(url, 256 * 1024 * 1024 + 1, timeout=120)
    except urllib.error.HTTPError:
        raise
    except UNREACHABLE as error:
        raise ValueError("registry unreachable: " + url) from error
    policy.require(
        npm_integrity(raw) == integrity, "published npm tarball differs from its integrity"
    )
    path.write_bytes(raw)
    return package.members(path, "package")


def same_but_build_directory(published, approved):
    """True when two npm file sets differ only in the package check's build directory
    inside paludarium.wasm: the same source built by another package check."""

    def plain(files):
        return {
            n: BUILD_DIRECTORY.sub(b"target/release-evidence/package-N/", d)
            if n == "paludarium.wasm"
            else d
            for n, d in files.items()
        }

    return plain(published) == plain(approved)


def uploaded_metadata(url, sleep=None, clock=None, fresh=None):
    """A just-uploaded version can stay 404 for minutes (a new npm package took five), so wait for it.

    fresh, when given, makes the URL of each try (jsr_uncached)."""
    sleep = sleep or time.sleep
    clock = clock or time.monotonic
    deadline = clock() + UPLOAD_VISIBLE_SECONDS
    while True:
        try:
            return registry_json(url, fresh)
        except urllib.error.HTTPError as error:
            if error.code != 404 or clock() >= deadline:
                raise
        sleep(UPLOAD_POLL_SECONDS)


def dry_run_crate(source, name, version):
    # Current Cargo writes the dry-run crate to target/package/tmp-crate/; older Cargo to target/package/.
    file = name + "-" + version + ".crate"
    found = [
        p
        for p in (source / "target/package/tmp-crate" / file, source / "target/package" / file)
        if p.is_file()
    ]
    policy.require(
        len(found) == 1, "dry-run crate absent or ambiguous: " + file + "; no upload allowed"
    )
    return found[0]


def publish_artifacts(root, evidence):
    """Reachable only in the CI publish job on main, after the same-head evidence."""
    import zipfile

    approved = authorize(root, evidence)
    directory = root / "target/release-evidence"
    result = json.loads((directory / "package-result.json").read_bytes())
    policy.require(
        result["passed"] is True
        and result["head"] == approved["head"]
        and result["local_snapshot"] is False,
        "package artifact wrong head/result",
    )
    crates = list(directory.glob("**/source/target/package/*.crate"))
    inventory = policy.inventory(root)
    actual = package.inspect_crates(crates, inventory)
    policy.require(actual == result["crates"], "prepared crates changed")
    tarballs = list(directory.glob("package-*/*.tgz"))
    policy.require(len(tarballs) == 1, "npm artifact absent/ambiguous")
    expected = dict(
        version=approved["version"],
        head=approved["head"],
        source_sha256=result["source_sha256"],
        tar_sha256=result["npm"]["tar_sha256"],
        wasm_sha256=result["npm"]["wasm_sha256"],
        source_files={
            n: r["sha256"] for n, r in result["npm"]["files"].items() if n in package.REQUIRED_JS
        },
    )
    package.inspect_npm(tarballs[0], expected)
    archives = list(directory.glob("package-*/source-snapshot.zip"))
    policy.require(len(archives) == 1, "source snapshot ambiguous")
    source = root / "target/release-evidence/publish-source"
    source.mkdir()
    with zipfile.ZipFile(archives[0]) as archive:
        names = archive.namelist()
        policy.require(len(names) == len(set(names)), "source snapshot duplicate")
        for name in names:
            path = Path(name)
            policy.require(
                not path.is_absolute() and ".." not in path.parts and "\\" not in name,
                "unsafe source snapshot",
            )
            target = source / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.read(name))
    policy.require(
        package.sha(json.dumps(snapshot(source, [Path(n) for n in names]), sort_keys=True).encode())
        == result["source_sha256"],
        "source snapshot differs",
    )
    toolchain = __import__("tomllib").loads((source / "rust-toolchain.toml").read_text())[
        "toolchain"
    ]["channel"]
    cargos = list(rustup_toolchains().glob(toolchain + "-*/bin/cargo"))
    policy.require(len(cargos) == 1, "actual pinned Cargo absent")
    cargo = cargos[0]
    env = dict(
        os.environ,
        RUSTC=str(cargo.with_name("rustc")),
        RUSTDOC=str(cargo.with_name("rustdoc")),
        PATH=str(cargo.parent) + os.pathsep + os.environ["PATH"],
    )
    # JSR gets the same verified files as npm, without package.json and with
    # jsr.json from the verified source snapshot.
    npm_files = package.members(tarballs[0], "package")
    jsr_config = (source / "packages/paludarium-wasm/jsr.json").read_bytes()
    files = package.jsr_files(npm_files, jsr_config, approved["version"])
    manifest = package.jsr_manifest(files)
    policy.require(manifest == result["jsr"]["files"], "prepared JSR files changed")
    dry_env, cargo_env, npm_env, jsr_env = publication_environments(env)
    completed = []
    attempted = []
    uploaded = []
    try:
        for name in approved["order"]:
            try:
                existing = registry_json(
                    "https://crates.io/api/v1/crates/" + name + "/" + approved["version"]
                )
            except urllib.error.HTTPError as error:
                if error.code != 404:
                    raise
            else:
                registry_state(
                    200,
                    dict(
                        version=existing["version"]["num"],
                        digest=existing["version"]["checksum"],
                        yanked=existing["version"].get("yanked"),
                    ),
                    approved["version"],
                    actual[name]["sha256"],
                )
                completed.append(name)
                continue
            # Dry-run reassembly must match the previously checked artifact.
            checked_command(
                [
                    str(cargo),
                    "publish",
                    "--locked",
                    "--dry-run",
                    "--no-verify",
                    "--manifest-path",
                    str(source / "Cargo.toml"),
                    "-p",
                    name,
                ],
                source,
                directory / ("dry-" + name),
                [Path(n) for n in names],
                900,
                dry_env,
            )
            candidate = dry_run_crate(source, name, approved["version"])
            policy.require(
                package.sha(candidate.read_bytes()) == actual[name]["sha256"],
                "publish reassembly changed; no upload allowed",
            )
            attempted.append(name)
            checked_command(
                [
                    str(cargo),
                    "publish",
                    "--locked",
                    "--no-verify",
                    "--manifest-path",
                    str(source / "Cargo.toml"),
                    "-p",
                    name,
                ],
                source,
                directory / ("publish-" + name),
                [Path(n) for n in names],
                900,
                cargo_env,
            )
            uploaded.append(name)
            body = uploaded_metadata(
                "https://crates.io/api/v1/crates/" + name + "/" + approved["version"]
            )
            registry_state(
                200,
                dict(
                    version=body["version"]["num"],
                    digest=body["version"]["checksum"],
                    yanked=body["version"].get("yanked"),
                ),
                approved["version"],
                actual[name]["sha256"],
            )
            completed.append(name)
        node = Path(os.environ["PALUDARIUM_TEST_NODE"])
        npm = Path(os.environ["PALUDARIUM_RELEASE_NPM"])
        integrity = npm_integrity(tarballs[0].read_bytes())
        url = NPM_PACKAGE_URL + "/" + approved["version"]
        present = True
        try:
            body = registry_json(url)
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
            present = False
            attempted.append("@aletheia-works/paludarium-wasm")
            require_success(
                run_command(
                    [
                        str(node),
                        str(npm),
                        "publish",
                        str(tarballs[0]),
                        "--access",
                        "public",
                        "--provenance",
                        "--ignore-scripts",
                    ],
                    root,
                    directory / "publish-npm",
                    120,
                    npm_env,
                )
            )
            uploaded.append("@aletheia-works/paludarium-wasm")
            body = uploaded_metadata(url)
        dist = body.get("dist")
        published_integrity = dist.get("integrity") if isinstance(dist, dict) else None
        policy.require(
            isinstance(published_integrity, str), "existing version digest mismatch: no integrity"
        )
        if present and published_integrity != integrity:
            # A later head finishing a stopped publication rebuilds the Wasm in another
            # build directory. That version is the same source only when nothing but
            # that directory name differs; JSR then gets the published files, so that
            # JSR and npm hold the same bytes. Any other difference stops here.
            published = published_npm_files(
                approved["version"], published_integrity, directory / "published-npm.tgz"
            )
            if same_but_build_directory(published, npm_files):
                print(
                    "npm {} differs only in the build directory; JSR gets its files".format(
                        approved["version"]
                    ),
                    file=sys.stderr,
                )
                integrity = published_integrity
                files = package.jsr_files(published, jsr_config, approved["version"])
                manifest = package.jsr_manifest(files)
        registry_state(
            200,
            dict(version=body.get("version"), digest=published_integrity),
            approved["version"],
            integrity,
        )
        completed.append("@aletheia-works/paludarium-wasm")
        url = JSR_PACKAGE_URL + "/" + approved["version"] + "_meta.json"
        try:
            body = registry_json(url, jsr_uncached)
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
            deno = Path(os.environ["PALUDARIUM_RELEASE_DENO"])
            # As for the crates: the dry run of the same stage must list exactly
            # the approved files before anything is uploaded.
            package.deno_publish(deno, files, directory / "dry-jsr", dry_env, dry_run=True)
            attempted.append(JSR_KEY)
            package.deno_publish(deno, files, directory / "publish-jsr", jsr_env, dry_run=False)
            uploaded.append(JSR_KEY)
            body = uploaded_metadata(url, fresh=jsr_uncached)
        policy.require(body.get("manifest") == manifest, "JSR version files differ")
        versions = registry_json(JSR_PACKAGE_URL + "/meta.json", jsr_uncached).get("versions", {})
        policy.require(approved["version"] in versions, "JSR version not listed")
        policy.require(
            versions[approved["version"]].get("yanked") is not True, "existing version is yanked"
        )
        completed.append(JSR_KEY)
        return dict(published=completed, head=approved["head"], version=approved["version"])
    finally:
        with (directory / "publication-progress.json").open("x") as f:
            json.dump(
                dict(
                    completed=completed,
                    attempted=attempted,
                    uploaded_but_possibly_unverified=uploaded,
                    automatic_retry=False,
                ),
                f,
                indent=2,
            )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--mode",
        choices=[
            "validate",
            "package-check",
            "preflight",
            "authorize",
            "fetch-acceptance",
            "publish",
        ],
        required=True,
    )
    parser.add_argument("--output", type=Path)
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    if args.mode == "validate":
        result = validate(ROOT)
    elif args.mode == "package-check":
        from package import package_check

        result = package_check(ROOT)
    elif args.mode == "preflight":
        result = preflight(ROOT)
    elif args.mode == "authorize":
        result = authorize(ROOT, args.evidence)
    elif args.mode == "fetch-acceptance":
        result = fetch_acceptance(ROOT)
    else:
        result = publish_artifacts(ROOT, args.evidence)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x") as f:
            json.dump(result, f, indent=2)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
