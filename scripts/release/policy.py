"""Release eligibility. Pure checks never create tags, approve jobs or publish."""

import http.client
import json
import re
import ssl
import sys
import time
import tomllib
import urllib.error
from pathlib import Path

PUBLIC = (
    "paludarium-types",
    "paludarium-decoder",
    "paludarium-mmu",
    "paludarium-host",
    "paludarium-vfs",
    "paludarium-loader",
    "paludarium-cpu",
    "paludarium-jit",
    "paludarium-jit-native",
    "paludarium-kernel",
    "paludarium-runtime",
    "paludarium",
)
PRIVATE = {"paludarium-harness", "paludarium-wasm"}
REPOSITORY = "aletheia-works/paludarium"
REQUIRED = {
    "three-os",
    "lint",
    "dependencies",
    "linux-differential",
    "rust-coverage",
    "js-coverage",
    "terminal-coverage",
    "package-check",
}
ACCEPTANCE = {"probe", "aube", "wasm-modes", "performance"}


def require(value, message):
    if not value:
        raise ValueError(message)


# Seconds before each new try of a read (a GET) of the GitHub API or of a
# registry (crates.io, npm, JSR) that got no answer (a lost connection, a
# timeout, a TLS, network or DNS failure, a malformed answer) or a 5xx answer
# (Publish run 49308895635 attempt 3 stopped on one RemoteDisconnected from
# the GitHub API). Writes (POSTs, registry uploads) are never tried again: a
# lost answer does not say whether they took effect.
READ_RETRY_DELAYS = (5, 20, 60)

# What a request raises when it got no answer: every OSError (URLError, a
# lost connection, a timeout, a TLS, network or DNS failure) and every
# HTTPException (IncompleteRead, BadStatusLine, LineTooLong). An HTTPError,
# also an OSError, is an answer: every caller tells it apart first. A local
# OSError inside a read (a PermissionError, say) also counts, so it too is
# tried again and then reported as unreachable; the reads here only touch
# the network, so the wider name costs nothing. A read that never got an
# answer after its last try, or one never tried again (a certificate that
# failed verification, see transient), ends as each caller's "unreachable"
# ValueError.
UNREACHABLE = (OSError, http.client.HTTPException)


def transient(error):
    """Whether a read that failed so may succeed when tried again: a 5xx, or
    no answer, except a certificate that failed verification, which a new
    try does not change."""
    if isinstance(error, urllib.error.HTTPError):
        return error.code >= 500
    if isinstance(error, urllib.error.URLError):
        error = error.reason
    return isinstance(error, UNREACHABLE) and not isinstance(error, ssl.SSLCertVerificationError)


def read_with_retries(read, what):
    """read(), tried again after each of READ_RETRY_DELAYS while it fails
    transiently; any other failure, or the last one, is raised."""
    for delay in (*READ_RETRY_DELAYS, None):
        try:
            return read()
        except Exception as error:
            if delay is None or not transient(error):
                raise
            print(f"{what}: {error!r}; trying again in {delay:d} s", file=sys.stderr)
            time.sleep(delay)


def dependency_order(packages):
    result, active, done = [], set(), set()

    def visit(name):
        require(name in packages, "unknown public dependency: " + name)
        require(name not in active, "dependency cycle: " + name)
        if name in done:
            return
        active.add(name)
        for dep in sorted(packages[name]["dependencies"]):
            visit(dep)
        active.remove(name)
        done.add(name)
        result.append(name)

    for name in sorted(packages):
        visit(name)
    return result


def inventory(root):
    root = Path(root)
    workspace = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]
    shared = workspace["dependencies"]
    version = workspace["package"]["version"]
    packages = {}
    private = {}
    for member in workspace["members"]:
        manifest = tomllib.loads((root / member / "Cargo.toml").read_text())
        p = manifest["package"]
        name = p["name"]
        require(name not in packages and name not in private, "duplicate package")
        actual = p.get("version")
        actual = version if actual == {"workspace": True} else actual
        require(actual == version, "workspace version mismatch")
        dependencies = {}
        tables = [manifest.get("dependencies", {}), manifest.get("build-dependencies", {})]
        for target in manifest.get("target", {}).values():
            tables.extend([target.get("dependencies", {}), target.get("build-dependencies", {})])
        for table in tables:
            for alias, dep in table.items():
                if isinstance(dep, str):
                    continue
                dep = shared[alias] if dep.get("workspace") else dep
                require(
                    "git" not in dep and dep.get("registry", "crates-io") == "crates-io",
                    "non-crates.io dependency",
                )
                target = dep.get("package", alias)
                if "path" in dep:
                    require(
                        target in PUBLIC and dep.get("version") == version,
                        "missing/incorrect public dependency version",
                    )
                    dependencies[target] = dep["version"]
        row = dict(
            path=member,
            name=name,
            version=actual,
            dependencies=dependencies,
            publish=p.get("publish", True),
            description=p.get("description"),
            repository=p.get("repository"),
            readme=p.get("readme"),
        )
        (private if name in PRIVATE else packages)[name] = row
    require(
        set(packages) == set(PUBLIC) and set(private) == PRIVATE,
        "public/private package population differs",
    )
    order = dependency_order(packages)
    npm = json.loads((root / "packages/paludarium-wasm/package.json").read_bytes())
    require(
        npm["name"] == "@aletheia-works/paludarium-wasm" and npm["version"] == version,
        "npm identity/version differs",
    )
    return dict(version=version, packages=packages, private=private, order=order, npm=npm)


def protected_environment(environment):
    require(environment.get("name") == "release", "release environment absent")
    # Publication needs no person's approval: the same-head evidence gate decides.
    # The environment names the Trusted Publisher, and administrator bypass stays off.
    require(
        environment.get("can_admins_bypass") is False, "admin protection bypass is enabled/unknown"
    )
    return True


def release_gate(state, manifests):
    require(state.get("repository") == REPOSITORY, "repository is not authorized")
    version = manifests["version"]
    require(
        re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", version) and version != "0.0.0",
        "release version undecided/invalid",
    )
    require(state.get("tag") == "v" + version, "tag/version mismatch")
    commit = state["commit"]
    head = commit["sha"]
    require(re.fullmatch("[0-9a-f]{40}", head), "invalid head")
    require(commit["commit"]["verification"]["verified"] is True, "head signature unverified")
    compare = state["main_compare"]
    require(
        compare["base_commit"]["sha"] == head and compare["status"] in ("identical", "ahead"),
        "tag not reachable from main",
    )
    runs = state.get("quality", [])
    require(
        len(runs) == len(REQUIRED) and {r["purpose"] for r in runs} == REQUIRED,
        "missing/duplicate quality evidence",
    )
    for run in runs:
        require(
            run["repository"] == REPOSITORY
            and run["head_sha"] == head
            and run["status"] == "completed"
            and run["conclusion"] == "success",
            "quality failed/unfinished/wrong source",
        )
        require(type(run["id"]) is int and run["id"] > 0, "invalid run identity")
    evidence = state.get("acceptance", [])
    require(
        {e["id"] for e in evidence} == ACCEPTANCE and len(evidence) == len(ACCEPTANCE),
        "missing acceptance condition",
    )
    for e in evidence:
        require(
            e["head"] == head
            and e["passed"] is True
            and re.fullmatch("[0-9a-f]{64}", e["artifact_sha256"]),
            "acceptance unverified",
        )
    protected_environment(state.get("environment", {}))
    return dict(eligible=True, head=head, version=version, order=manifests["order"])
