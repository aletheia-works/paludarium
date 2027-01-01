#!/usr/bin/env python3
"""Move a pin to its latest release: the nightly Rust, rust-version, the kernel or a guest.

    bump-pins.py toolchain --body body.md      # rust-toolchain.toml, source-lock.json
    bump-pins.py rust-version --body body.md   # Cargo.toml: the latest stable Rust
    bump-pins.py kernel --body body.md         # ci/latest-kernel/kernel.json: the newest tag
    bump-pins.py aube --body body.md           # source-lock.json, evidence.py, the feature pages
    bump-pins.py ripgrep --body body.md        # the same for ripgrep
    bump-pins.py coreutils --body body.md      # the same for uutils coreutils
    bump-pins.py brush --body body.md          # the same for brush
    bump-pins.py --self-test

A guest's bump also drops each of its advisory exceptions whose crate the
release's Cargo.lock no longer has, since the audit denies an unused one.

When the pin moves, the pull request title goes to stdout and its body to
--body; when the pin is already the latest, nothing is printed.
.github/workflows/release-pr.yml runs it every week and opens the pull request.
"""

import argparse
import ast
import datetime
import hashlib
import io
import json
import os
import posixpath
import re
import sys
import tarfile
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLCHAIN_FILE = "rust-toolchain.toml"
WORKSPACE_MANIFEST = "Cargo.toml"
SOURCE_LOCK = "tests/guests/programs/source-lock.json"
FEATURE_PAGES = ("docs/guide/features.md", "docs/ja/guide/features.md")
EVIDENCE = "tests/guests/programs/evidence.py"
DIST = "https://static.rust-lang.org/dist"
KERNEL = "ci/latest-kernel/kernel.json"
REPORTED = "crates/paludarium-types/src/lib.rs"
MAINLINE = "https://kernel.ubuntu.com/mainline"
# The guests built from a fixed release: their GitHub repositories.
GUESTS = {
    "aube": "aubepkg/aube",
    "ripgrep": "BurntSushi/ripgrep",
    "coreutils": "uutils/coreutils",
    "brush": "reubeno/brush",
}
# The guests whose audit ignores advisories: the source-lock.json key and the
# evidence.py list that both hold the exceptions.
GUEST_ADVISORIES = {
    "aube": ("guest_advisory_exceptions", "ADVISORY_EXCEPTIONS"),
    "ripgrep": ("ripgrep_advisory_exceptions", "RIPGREP_ADVISORY_EXCEPTIONS"),
    "coreutils": ("coreutils_advisory_exceptions", "COREUTILS_ADVISORY_EXCEPTIONS"),
    "brush": ("brush_advisory_exceptions", "BRUSH_ADVISORY_EXCEPTIONS"),
}
# What a guest's bump must also check, beyond its build, audit and tests.
GUEST_NOTES = {
    "coreutils": [
        "",
        "coreutils_license_exceptions in source-lock.json names notify by its exact",
        "version (CC0-1.0, allowed for coreutils and, apart from it, for brush). If the",
        "release moves notify, the build stops there: update the version in",
        "source-lock.json and tests/guests/programs/evidence.py, and only for the same",
        "license. brush may still lock the old version: then add the new version's",
        "entry to LICENSE_TEXTS in evidence.py beside the old one, not in its place.",
        "tests/guests/programs/runner-tests/test_policy.py and test_build.py name",
        "the version too.",
    ],
    "brush": [
        "",
        "brush_license_exceptions in source-lock.json names five crates by their exact",
        "versions (notify and tiny-keccak CC0-1.0, terminfo WTFPL, colored and indent",
        "MPL-2.0, allowed for brush only). If the release moves one of them, the build",
        "stops there: update the version in source-lock.json and",
        "tests/guests/programs/evidence.py, and only for the same license. coreutils",
        "has its own exception for notify: if it still locks the old version, add the",
        "new version's entry to LICENSE_TEXTS in evidence.py beside the old one.",
        "tests/guests/programs/runner-tests/test_policy.py and test_build.py name",
        "these versions too.",
    ],
}
# The hosts CI and contributors build on; each needs the whole toolchain.
HOSTS = ("x86_64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-pc-windows-msvc")
# A nightly with a missing component is skipped; give up after this many days.
LOOKBACK_DAYS = 14


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "paludarium-bump-pins"})
    token = os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def replace_once(text, old, new, where):
    if text.count(old) != 1:
        raise SystemExit(f"{where}: expected exactly one {old!r}, found {text.count(old)}")
    return text.replace(old, new)


def edit(path, old, new):
    file = ROOT / path
    file.write_text(replace_once(file.read_text(), old, new, path))


def nightly_complete(manifest, components, targets):
    """Whether every host has rustc, cargo, the components and the targets' std."""
    renames = {name: value["to"] for name, value in manifest.get("renames", {}).items()}
    packages = manifest["pkg"]

    def available(name, target):
        entry = packages.get(renames.get(name, name), {}).get("target", {})
        return entry.get(target, entry.get("*", {})).get("available", False)

    return all(
        available(name, host) for host in HOSTS for name in ("rustc", "cargo", *components)
    ) and all(available("rust-std", target) for target in targets)


def rustc_commit(manifest):
    match = re.search(r"\(([0-9a-f]{7,40}) ", manifest["pkg"]["rustc"]["version"])
    return match.group(1) if match else None


def bump_toolchain(get=fetch):
    pinned = tomllib.loads((ROOT / TOOLCHAIN_FILE).read_text())["toolchain"]
    channel = pinned["channel"]
    current = datetime.date.fromisoformat(channel.removeprefix("nightly-"))
    latest = tomllib.loads(get(f"{DIST}/channel-rust-nightly.toml").decode())
    day = datetime.date.fromisoformat(latest["date"])
    manifest = latest
    for _ in range(LOOKBACK_DAYS):
        if day <= current:
            return None
        if manifest is None:
            manifest = tomllib.loads(get(f"{DIST}/{day}/channel-rust-nightly.toml").decode())
        if nightly_complete(manifest, pinned.get("components", []), pinned.get("targets", [])):
            break
        print(f"nightly-{day} lacks a component or target; trying the day before", file=sys.stderr)
        day -= datetime.timedelta(days=1)
        manifest = None
    else:
        raise SystemExit(f"no complete nightly in the last {LOOKBACK_DAYS} days")
    new = f"nightly-{day}"
    old_manifest = tomllib.loads(get(f"{DIST}/{current}/channel-rust-nightly.toml").decode())
    edit(TOOLCHAIN_FILE, f'channel = "{channel}"', f'channel = "{new}"')
    edit(SOURCE_LOCK, f'"toolchain": "{channel}"', f'"toolchain": "{new}"')
    old_commit, new_commit = rustc_commit(old_manifest), rustc_commit(manifest)
    lines = [
        f"Moves the pinned Rust toolchain from `{channel}` to `{new}`, the latest nightly",
        f"with {', '.join(pinned.get('components', []))} and the "
        f"{', '.join(pinned.get('targets', []))} targets on {', '.join(HOSTS)}.",
        "",
        f"- Before: `{old_manifest['pkg']['rustc']['version']}`",
        f"- After: `{manifest['pkg']['rustc']['version']}`",
    ]
    if old_commit and new_commit:
        lines.append(
            f"- Changes: https://github.com/rust-lang/rust/compare/{old_commit}...{new_commit}"
        )
    return f"chore(toolchain): bump the pinned nightly to {new}", "\n".join(lines)


def version(tag):
    return tuple(int(part) for part in re.findall(r"\d+", tag))


def bump_rust_version(get=fetch):
    """Moves the workspace's rust-version to the latest stable Rust, patch releases too."""
    pinned = tomllib.loads((ROOT / WORKSPACE_MANIFEST).read_text())["workspace"]["package"][
        "rust-version"
    ]
    stable = tomllib.loads(get(f"{DIST}/channel-rust-stable.toml").decode())
    full = stable["pkg"]["rust"]["version"]
    match = re.match(r"(\d+\.\d+\.\d+) ", full)
    if not match:
        raise SystemExit(f"unexpected stable version {full!r}")
    new = match.group(1)
    # A pin without a patch number ("1.100") compares as patch 0.
    if version(new) <= version(pinned) + (0,) * (3 - len(version(pinned))):
        return None
    edit(WORKSPACE_MANIFEST, f'rust-version = "{pinned}"', f'rust-version = "{new}"')
    body = "\n".join(
        [
            f"Moves `rust-version` from {pinned} to {new}, the latest stable Rust (`{full}`).",
            "",
            f"- Release notes: https://github.com/rust-lang/rust/releases/tag/{new}",
            "",
            "The stable clippy job in ci.yml checks that the crates build with it. If it",
            "fails, make the code build with stable rather than leaving rust-version behind.",
        ]
    )
    return f"chore(toolchain): raise rust-version to {new}, the latest stable Rust", body


def kernel_tag(tag):
    """A tag of Linus's tree as a sort key: v7.4-rc7 < v7.4 < v7.5-rc1. A stable
    release (v7.3.9) is not one."""
    match = re.fullmatch(r"v(\d+)\.(\d+)(?:-rc(\d+))?", tag)
    if not match:
        return None
    major, minor, rc = match.groups()
    return int(major), int(minor), int(rc) if rc else 1000


def kernel_debs(tag, get):
    """The release and packages of Ubuntu's amd64 build of a tag, or None
    while there is none."""
    base = f"{MAINLINE}/{tag}/amd64"
    try:
        sums = get(f"{base}/CHECKSUMS").decode()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise
    debs, releases = [], set()
    for package in ("linux-image-unsigned", "linux-modules"):
        found = re.findall(
            rf"^([0-9a-f]{{64}})  ({package}-([\w.]+-[\w.]+-generic)_[\w.+~-]+_amd64\.deb)$",
            sums,
            re.M,
        )
        if len(found) != 1:
            return None
        sha256, name, release = found[0]
        releases.add(release)
        debs.append({"url": f"{base}/{name}", "sha256": sha256})
    return (releases.pop(), debs) if len(releases) == 1 else None


def bump_kernel(get=fetch):
    pinned = json.loads((ROOT / KERNEL).read_text())["tag"]
    listed = set(re.findall(r'href="(v[^"/]+)/"', get(f"{MAINLINE}/").decode()))
    newer = [tag for tag in listed if (kernel_tag(tag) or (0,)) > kernel_tag(pinned)]
    # A tag whose build failed or is not there yet is left for a later week.
    for tag in sorted(newer, key=kernel_tag, reverse=True):
        build = kernel_debs(tag, get)
        if build:
            break
    else:
        return None
    release, debs = build
    version = re.compile(r"^linux_version!\((\d+), (\d+), \d+\);$", re.M)
    reported = version.findall((ROOT / REPORTED).read_text(encoding="utf-8"))
    if len(reported) != 1:
        raise ValueError(f"{REPORTED}: no single linux_version! line")
    major, minor = reported[0]
    drift = []
    if kernel_tag(tag)[:2] != (int(major), int(minor)):
        drift = [
            "",
            f"The emulator still reports Linux {major}.{minor}. Raise it in a pull request of its",
            'own, by the steps in "The kernel version a program sees" in docs/design/decisions.md.',
        ]
    pin = {"tag": tag, "release": release, "debs": debs}
    (ROOT / KERNEL).write_text(json.dumps(pin, indent=2) + "\n")
    body = "\n".join(
        [
            f"Moves the kernel of the nightly differential tests from {pinned} to {tag},",
            "the newest tag of Linux that Ubuntu's mainline builds have.",
            "",
            f"- Changes: https://github.com/torvalds/linux/compare/{pinned}...{tag}",
            f"- Build: {MAINLINE}/{tag}/",
            *(f"- `{deb['url'].rsplit('/', 1)[1]}`: SHA-256 `{deb['sha256']}`" for deb in debs),
            "",
            "The `Latest kernel` check runs the differential tests on it. ci-ok does not need",
            "that check, so this pull request does not merge itself: read its result first.",
            "Add each new difference to ci/latest-kernel/known-differences.txt with its reason,",
            "take out each case that no longer differs, and hand the new ones on to be fixed.",
            *drift,
        ]
    )
    return f"chore(ci): bump the latest kernel to {tag}", body


def edit_line(path, marker, old, new):
    """Replaces `old` with `new` on the one line of `path` that has `marker` and `old`."""
    file = ROOT / path
    lines = file.read_text().splitlines(keepends=True)
    hits = [i for i, line in enumerate(lines) if marker in line and old in line]
    if len(hits) != 1:
        raise SystemExit(f"{path}: expected one {marker} line naming {old}, found {len(hits)}")
    lines[hits[0]] = replace_once(lines[hits[0]], old, new, path)
    file.write_text("".join(lines))


def archive_tree(archive, top):
    """The hash of the tree in `archive`, the bytes of a tar file that holds
    the one directory `top`, as `tree_digest` of tests/guests/programs/evidence.py
    gives it for that directory unpacked; and the content of each file by
    its path."""
    files, links = {}, {}
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for member in tar.getmembers():
            if member.name == top and member.isdir():
                continue
            if not member.name.startswith(top + "/"):
                raise SystemExit(f"the archive holds {member.name}, outside {top}")
            relative = member.name[len(top) + 1 :]
            if any(part in ("", ".", "..") for part in relative.split("/")):
                raise SystemExit(f"the archive holds {member.name}, which is no plain path")
            if "\n" in member.name or (member.issym() and "\n" in member.linkname):
                raise SystemExit(f"the archive's {member.name!r} has a line break")
            if member.isdir():
                continue
            # Unpacking writes a second entry of a name over or through the
            # first, so its result is not told from the entries alone.
            if relative in files or relative in links:
                raise SystemExit(f"the archive holds {member.name} twice")
            if member.issym():
                # Unpacking may write such a text another way, by the version
                # of Python; any other is on disk as it is here.
                if posixpath.normpath(member.linkname) != member.linkname:
                    raise SystemExit(
                        f"the archive's link {member.name} has a text that is not normalized"
                    )
                links[relative] = member.linkname
            elif member.isreg() or member.islnk():
                files[relative] = tar.extractfile(member).read()
            else:
                raise SystemExit(f"the archive's {member.name} is no file, link or directory")
    entries = [f"l {path}\0{text}\n" for path, text in links.items()] + [
        f"f {path}\0{hashlib.sha256(data).hexdigest()}\n" for path, data in files.items()
    ]
    text = "".join(sorted(entries))
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest(), files


def locked_crates(cargo_lock):
    """Every package of a Cargo.lock as "name@version"."""
    packages = tomllib.loads(cargo_lock.decode()).get("package", [])
    return {f"{package['name']}@{package['version']}" for package in packages}


def json_exceptions(exceptions):
    """The list as source-lock.json writes it under its top-level key."""
    return json.dumps(exceptions, indent=2).replace("\n", "\n  ")


def python_exceptions(variable, exceptions):
    """The list as evidence.py assigns it, in the formatter's style."""
    if not exceptions:
        return f"{variable} = []\n"
    lines = [f"{variable} = ["]
    for exception in exceptions:
        lines.append("    {")
        lines += [f"        {json.dumps(k)}: {json.dumps(v)}," for k, v in exception.items()]
        lines.append("    },")
    return "\n".join([*lines, "]"]) + "\n"


def json_value_span(text, key):
    """Where the value of the one top-level `key` of source-lock.json is."""
    marker = f'\n  "{key}": '
    if text.count(marker) != 1:
        raise SystemExit(f"{SOURCE_LOCK}: expected one {key}, found {text.count(marker)}")
    start = text.index(marker) + len(marker)
    value, end = json.JSONDecoder().raw_decode(text, start)
    return value, start, end


def python_assignment_span(text, variable):
    """The lines of evidence.py that assign `variable`, and its value."""
    nodes = [
        node
        for node in ast.parse(text).body
        if isinstance(node, ast.Assign)
        and [getattr(target, "id", None) for target in node.targets] == [variable]
    ]
    if len(nodes) != 1:
        raise SystemExit(f"{EVIDENCE}: expected one {variable}, found {len(nodes)}")
    lines = text.splitlines(keepends=True)
    start = sum(len(line) for line in lines[: nodes[0].lineno - 1])
    end = sum(len(line) for line in lines[: nodes[0].end_lineno])
    return ast.literal_eval(nodes[0].value), start, end


def drop_unused_advisories(name, crates):
    """Removes the guest's advisory exceptions whose crate is not in `crates`."""
    if name not in GUEST_ADVISORIES:
        return []
    key, variable = GUEST_ADVISORIES[name]
    lock_text = (ROOT / SOURCE_LOCK).read_text()
    locked, start, end = json_value_span(lock_text, key)
    evidence_text = (ROOT / EVIDENCE).read_text()
    approved, first, last = python_assignment_span(evidence_text, variable)
    if locked != approved:
        raise SystemExit(f"{SOURCE_LOCK} {key} and {EVIDENCE} {variable} differ")
    kept = [exception for exception in locked if exception["crate"] in crates]
    if kept == locked:
        return []
    (ROOT / SOURCE_LOCK).write_text(lock_text[:start] + json_exceptions(kept) + lock_text[end:])
    (ROOT / EVIDENCE).write_text(
        evidence_text[:first] + python_exceptions(variable, kept) + evidence_text[last:]
    )
    return [exception for exception in locked if exception not in kept]


def bump_guest(name, get=fetch):
    repository = GUESTS[name]
    lock = json.loads((ROOT / SOURCE_LOCK).read_text())[name]
    release = json.loads(get(f"https://api.github.com/repos/{repository}/releases/latest"))
    tag = release["tag_name"]
    # A repository may release other packages too; only a tag named like the
    # pinned one, up to its version, is a release of the guest.
    if re.sub(r"\d.*", "", tag) != re.sub(r"\d.*", "", lock["tag"]):
        raise SystemExit(f"{repository}'s latest release {tag} is not named like {lock['tag']}")
    if version(tag) <= version(lock["tag"]):
        return None
    commit = json.loads(get(f"https://api.github.com/repos/{repository}/commits/{tag}"))["sha"]
    # The archive the guest build fetches: its whole tree is fixed, and its
    # Cargo.lock is read from it.
    archive = get(f"https://codeload.github.com/{repository}/tar.gz/{commit}")
    tree_sha256, files = archive_tree(archive, f"{repository.split('/')[1]}-{commit}")
    cargo_lock = files["Cargo.lock"]
    lock_sha256 = hashlib.sha256(cargo_lock).hexdigest()
    # source-lock.json holds each guest on one line.
    marker = f'"{name}": {{'
    edit_line(SOURCE_LOCK, marker, f'"tag": "{lock["tag"]}"', f'"tag": "{tag}"')
    edit_line(SOURCE_LOCK, marker, lock["revision"], commit)
    edit_line(SOURCE_LOCK, marker, lock["lock_sha256"], lock_sha256)
    edit_line(SOURCE_LOCK, marker, lock["tree_sha256"], tree_sha256)
    for page in FEATURE_PAGES:
        edit_line(page, f"**{name}**", lock["tag"], tag)
    dropped = drop_unused_advisories(name, locked_crates(cargo_lock))
    notes = [
        f"- Drops the advisory exception {a.get('id', 'for the yanked crate')}: "
        f"the release no longer locks {a['crate']}."
        for a in dropped
    ]
    body = "\n".join(
        [
            f"Moves the {name} guest from {lock['tag']} to {tag} ({commit}), its latest release.",
            "",
            f"- Release notes: {release['html_url']}",
            f"- Changes: https://github.com/{repository}/compare/{lock['tag']}...{tag}",
            f"- Cargo.lock SHA-256: `{lock_sha256}`",
            f"- Source tree SHA-256: `{tree_sha256}`",
            *notes,
            "",
            "If the guest build, its audit or the differential tests fail, fix the cause",
            f"in {name} itself rather than adding an exception here.",
            *GUEST_NOTES.get(name, []),
        ]
    )
    return f"chore(guests): bump {name} to {tag}", body


def self_test():
    import tempfile

    global ROOT

    def manifest(day, missing=()):
        def package(name, *targets):
            return {"target": {t: {"available": name not in missing} for t in targets}}

        return {
            "date": day,
            "renames": {"rustfmt": {"to": "rustfmt-preview"}},
            "pkg": {
                "rustc": {
                    "version": f"1.0.0-nightly (abcdef{day[-1]}0 {day})",
                    **package("rustc", *HOSTS),
                },
                "cargo": package("cargo", *HOSTS),
                "rustfmt-preview": package("rustfmt-preview", *HOSTS),
                "rust-src": package("rust-src", "*"),
                "rust-std": package("rust-std", *HOSTS, "wasm32-unknown-unknown"),
            },
        }

    def fake(manifests):
        def get(url):
            key = (
                "latest" if url.endswith("/dist/channel-rust-nightly.toml") else url.split("/")[-2]
            )
            return toml(manifests[key]).encode()

        return get

    def toml(value):
        # Just enough TOML for the fake manifests: tables of strings and booleans.
        out = []

        def walk(prefix, table):
            scalars = {k: v for k, v in table.items() if not isinstance(v, dict)}
            if prefix:
                out.append(f"[{prefix}]")
            for key, item in scalars.items():
                out.append(f"{json.dumps(key)} = {json.dumps(item)}")
            for key, item in table.items():
                if isinstance(item, dict):
                    walk(f"{prefix}.{json.dumps(key)}" if prefix else json.dumps(key), item)

        walk("", value)
        return "\n".join(out) + "\n"

    # The exceptions are written back exactly as the repository writes them.
    for key, variable in GUEST_ADVISORIES.values():
        text = (ROOT / SOURCE_LOCK).read_text()
        value, start, end = json_value_span(text, key)
        assert text[start:end] == json_exceptions(value), text[start:end]
        text = (ROOT / EVIDENCE).read_text()
        value, start, end = python_assignment_span(text, variable)
        assert text[start:end] == python_exceptions(variable, value), text[start:end]

    with tempfile.TemporaryDirectory() as tmp:
        ROOT = Path(tmp)
        (ROOT / SOURCE_LOCK).parent.mkdir(parents=True)

        def reset():
            (ROOT / TOOLCHAIN_FILE).write_text(
                '[toolchain]\nchannel = "nightly-2026-10-11"\ncomponents = ["rustfmt", "rust-src"]\n'
                'targets = ["wasm32-unknown-unknown"]\n'
            )
            (ROOT / SOURCE_LOCK).write_text('{\n  "toolchain": "nightly-2026-10-11"\n}\n')

        # The latest nightly is complete: take it.
        reset()
        title, body = bump_toolchain(
            fake({"latest": manifest("2026-10-22"), "2026-10-11": manifest("2026-10-11")})
        )
        assert title == "chore(toolchain): bump the pinned nightly to nightly-2026-10-22", title
        assert 'channel = "nightly-2026-10-22"' in (ROOT / TOOLCHAIN_FILE).read_text()
        assert '"toolchain": "nightly-2026-10-22"' in (ROOT / SOURCE_LOCK).read_text()
        assert "compare/abcdef10...abcdef20" in body, body
        # Missing rustfmt on the latest and rust-src the day before: step back two days.
        reset()
        title, _ = bump_toolchain(
            fake(
                {
                    "latest": manifest("2026-10-22", missing=("rustfmt-preview",)),
                    "2026-10-21": manifest("2026-10-21", missing=("rust-src",)),
                    "2026-10-20": manifest("2026-10-20"),
                    "2026-10-11": manifest("2026-10-11"),
                }
            )
        )
        assert title.endswith("nightly-2026-10-20"), title
        # Only incomplete nightlies newer than the pin: keep the pin.
        reset()
        assert (
            bump_toolchain(
                fake(
                    {
                        "latest": manifest("2026-10-12", missing=("rust-std",)),
                        "2026-10-11": manifest("2026-10-11"),
                    }
                )
            )
            is None
        )
        assert 'channel = "nightly-2026-10-11"' in (ROOT / TOOLCHAIN_FILE).read_text()
        # Already the latest.
        assert bump_toolchain(fake({"latest": manifest("2026-10-11")})) is None

        # rust-version follows the latest stable release, patch releases too,
        # and only upwards.
        def stable_get(full):
            return lambda url: toml({"pkg": {"rust": {"version": full}}}).encode()

        (ROOT / WORKSPACE_MANIFEST).write_text(
            '[workspace.package]\nversion = "0.1.0"\nrust-version = "1.100.0"\n'
        )
        assert bump_rust_version(stable_get("1.100.0 (abcdef012 2026-11-09)")) is None
        assert bump_rust_version(stable_get("1.99.1 (abcdef012 2026-10-15)")) is None
        title, body = bump_rust_version(stable_get("1.100.1 (abcdef012 2026-11-20)"))
        assert title == "chore(toolchain): raise rust-version to 1.100.1, the latest stable Rust"
        assert 'rust-version = "1.100.1"' in (ROOT / WORKSPACE_MANIFEST).read_text()
        assert "releases/tag/1.100.1" in body, body
        title, _ = bump_rust_version(stable_get("1.101.0 (abcdef012 2026-12-22)"))
        assert 'rust-version = "1.101.0"' in (ROOT / WORKSPACE_MANIFEST).read_text(), title
        # A pin without a patch number counts as patch 0.
        (ROOT / WORKSPACE_MANIFEST).write_text('[workspace.package]\nrust-version = "1.101"\n')
        assert bump_rust_version(stable_get("1.101.0 (abcdef012 2026-12-22)")) is None

        # A newer release moves the guest's tag, revision, lock digest and both
        # pages, and leaves the other guest alone.
        def guest_line(name, tag, revision, digest):
            return (
                f'  "{name}": {{"tag": "{tag}", "revision": "{revision}", '
                f'"lock_sha256": "{digest}", "tree_sha256": "{"9" * 64}"}}'
            )

        advisories = [
            {"id": "RUSTSEC-0000-0001", "crate": "kept@1.0.0", "reason": "still locked"},
            {"id": "RUSTSEC-0000-0002", "crate": "gone@2.0.0", "reason": "fixed"},
        ]
        # coreutils's: a yanked crate version, which has no advisory ID.
        yanked = [{"crate": "yanked@0.1.0", "reason": "is yanked"}]
        # ripgrep's: an advisory whose crate its next release no longer locks.
        searched = [{"id": "RUSTSEC-0000-0003", "crate": "rg-dep@3.0.0", "reason": "fixed"}]

        def write_advisories(exceptions, coreutils=(), ripgrep=()):
            (ROOT / SOURCE_LOCK).write_text(
                "{\n"
                + guest_line("aube", "v2.8.1", "a" * 40, "b" * 64)
                + ",\n"
                + guest_line("ripgrep", "15.2.0", "d" * 40, "e" * 64)
                + ",\n"
                + guest_line("coreutils", "0.13.0", "f" * 40, "0" * 64)
                + ',\n  "guest_advisory_exceptions": '
                + json_exceptions(exceptions)
                + ',\n  "coreutils_advisory_exceptions": '
                + json_exceptions(list(coreutils))
                + ',\n  "ripgrep_advisory_exceptions": '
                + json_exceptions(list(ripgrep))
                + "\n}\n"
            )
            (ROOT / EVIDENCE).parent.mkdir(parents=True, exist_ok=True)
            (ROOT / EVIDENCE).write_text(
                "# before\n"
                + python_exceptions("ADVISORY_EXCEPTIONS", exceptions)
                + python_exceptions("COREUTILS_ADVISORY_EXCEPTIONS", list(coreutils))
                + python_exceptions("RIPGREP_ADVISORY_EXCEPTIONS", list(ripgrep))
                + "AFTER = 1\n"
            )

        write_advisories(advisories, yanked, searched)
        for page in FEATURE_PAGES:
            (ROOT / page).parent.mkdir(parents=True, exist_ok=True)
            (ROOT / page).write_text(
                "- **probe**: x\n- **aube**: a package manager (v2.8.1).\n"
                "- **ripgrep**: a search tool (15.2.0).\n"
                "- **coreutils**: the uutils utilities (0.13.0).\n"
            )

        def aube_get(tag):
            def get(url):
                if url.endswith("/releases/latest"):
                    return json.dumps(
                        {"tag_name": tag, "html_url": "https://example.invalid"}
                    ).encode()
                if "/commits/" in url:
                    return json.dumps({"sha": "c" * 40}).encode()
                assert "codeload.github.com" in url and url.endswith("/tar.gz/" + "c" * 40), url
                return archive_of(url.split("/")[4] + "-" + "c" * 40)

            return get

        def archive_of(top, beside=None, kind=tarfile.REGTYPE, text=""):
            packed = io.BytesIO()
            with tarfile.open(fileobj=packed, mode="w:gz") as tar:
                for name, data in [(f"{top}/Cargo.lock", LOCK), (f"{top}/src/main.rs", b"fn")]:
                    member = tarfile.TarInfo(name)
                    member.size = len(data)
                    tar.addfile(member, io.BytesIO(data))
                link = tarfile.TarInfo(f"{top}/link")
                link.type, link.linkname = tarfile.SYMTYPE, "src/main.rs"
                tar.addfile(link)
                if beside:
                    other = tarfile.TarInfo(beside)
                    other.type, other.linkname = kind, text
                    tar.addfile(other)
            return packed.getvalue()

        def tree_of(lock):
            entries = [
                f"f Cargo.lock\0{hashlib.sha256(lock).hexdigest()}\n",
                "f src/main.rs\0" + hashlib.sha256(b"fn").hexdigest() + "\n",
                "l link\0src/main.rs\n",
            ]
            return hashlib.sha256("".join(sorted(entries)).encode()).hexdigest()

        LOCK = b'version = 4\n\n[[package]]\nname = "kept"\nversion = "1.0.0"\n'
        assert archive_tree(archive_of("a-1"), "a-1")[0] == tree_of(LOCK)
        # An archive with a name beside the one directory is refused.
        try:
            archive_tree(archive_of("a-1", beside="b-2"), "a-1")
        except SystemExit as refused:
            assert "outside a-1" in str(refused), refused
        else:
            raise AssertionError("an archive with a second name was taken")
        try:
            archive_tree(archive_of("a-1", beside="a-1/../b"), "a-1")
        except SystemExit as refused:
            assert "no plain path" in str(refused), refused
        else:
            raise AssertionError("an archive with a path that climbs was taken")
        for beside, kind, text, said in (
            ("a-1/pipe", tarfile.FIFOTYPE, "", "no file, link or directory"),
            ("a-1/two\nlines", tarfile.REGTYPE, "", "has a line break"),
            ("a-1/to", tarfile.SYMTYPE, "two\nlines", "has a line break"),
            ("a-1/dotted", tarfile.SYMTYPE, "./src", "not normalized"),
            ("a-1/around", tarfile.SYMTYPE, "src/../src", "not normalized"),
            ("a-1/src/main.rs", tarfile.SYMTYPE, "elsewhere", "twice"),
            ("a-1/link", tarfile.REGTYPE, "", "twice"),
        ):
            try:
                archive_tree(archive_of("a-1", beside=beside, kind=kind, text=text), "a-1")
            except SystemExit as refused:
                assert said in str(refused), refused
            else:
                raise AssertionError(f"an archive with {beside!r} was taken")
        assert bump_guest("aube", aube_get("v2.8.1")) is None
        assert bump_guest("aube", aube_get("v2.7.9")) is None
        # A release of another package of the repository is refused.
        try:
            bump_guest("aube", aube_get("aube-core-v9.0.0"))
        except SystemExit as refused:
            assert "is not named like v2" in str(refused), refused
        else:
            raise AssertionError("a release with another name was taken")
        title, body = bump_guest("aube", aube_get("v2.10.0"))
        assert title == "chore(guests): bump aube to v2.10.0", title
        locks = json.loads((ROOT / SOURCE_LOCK).read_text())
        lock = locks["aube"]
        assert lock == {
            "tag": "v2.10.0",
            "revision": "c" * 40,
            "lock_sha256": hashlib.sha256(LOCK).hexdigest(),
            "tree_sha256": tree_of(LOCK),
        }, lock
        # The exception whose crate the release no longer locks goes from both
        # files; the other stays, and so does the rest of evidence.py.
        assert locks["guest_advisory_exceptions"] == advisories[:1], locks
        evidence = (ROOT / EVIDENCE).read_text()
        assert (
            evidence
            == "# before\n"
            + python_exceptions("ADVISORY_EXCEPTIONS", advisories[:1])
            + python_exceptions("COREUTILS_ADVISORY_EXCEPTIONS", yanked)
            + python_exceptions("RIPGREP_ADVISORY_EXCEPTIONS", searched)
            + "AFTER = 1\n"
        ), evidence
        assert locks["coreutils_advisory_exceptions"] == yanked, locks
        assert "RUSTSEC-0000-0002" in body and "gone@2.0.0" in body, body
        assert "RUSTSEC-0000-0001" not in body, body
        for page in FEATURE_PAGES:
            assert "(v2.10.0)" in (ROOT / page).read_text()
        # ripgrep's own exception goes; aube's stay, though ripgrep's
        # Cargo.lock lacks their crate.
        LOCK = b"version = 4\n"
        title, body = bump_guest("ripgrep", aube_get("15.10.0"))
        assert title == "chore(guests): bump ripgrep to 15.10.0", title
        assert "RUSTSEC-0000-0003" in body and "rg-dep@3.0.0" in body, body
        locks = json.loads((ROOT / SOURCE_LOCK).read_text())
        assert locks["ripgrep_advisory_exceptions"] == [], locks
        assert locks["guest_advisory_exceptions"] == advisories[:1], locks
        assert "RIPGREP_ADVISORY_EXCEPTIONS = []\n" in (ROOT / EVIDENCE).read_text()
        assert locks["ripgrep"]["tag"] == "15.10.0" and locks["aube"] == lock, locks
        for page in FEATURE_PAGES:
            text = (ROOT / page).read_text()
            assert "(15.10.0)" in text and "(v2.10.0)" in text, text
        title, body = bump_guest("coreutils", aube_get("0.14.0"))
        assert title == "chore(guests): bump coreutils to 0.14.0", title
        assert "notify" in body, body
        # Its yanked-crate exception goes, named by its crate; aube's stays.
        assert "for the yanked crate" in body and "yanked@0.1.0" in body, body
        locks = json.loads((ROOT / SOURCE_LOCK).read_text())
        assert locks["coreutils_advisory_exceptions"] == [], locks
        assert "COREUTILS_ADVISORY_EXCEPTIONS = []\n" in (ROOT / EVIDENCE).read_text()
        assert locks["coreutils"]["tag"] == "0.14.0" and locks["ripgrep"]["tag"] == "15.10.0"
        for page in FEATURE_PAGES:
            assert "(0.14.0)" in (ROOT / page).read_text()
        assert locks["guest_advisory_exceptions"] == advisories[:1], locks
        # The last exception going leaves empty lists, and a bump that drops
        # nothing leaves both files as they were.
        title, body = bump_guest("aube", aube_get("v2.11.0"))
        assert json.loads((ROOT / SOURCE_LOCK).read_text())["guest_advisory_exceptions"] == []
        assert "ADVISORY_EXCEPTIONS = []\n" in (ROOT / EVIDENCE).read_text()
        assert "RUSTSEC-0000-0001" in body, body
        before = (ROOT / EVIDENCE).read_text(), (ROOT / SOURCE_LOCK).read_text()
        assert drop_unused_advisories("aube", set()) == []
        assert before == ((ROOT / EVIDENCE).read_text(), (ROOT / SOURCE_LOCK).read_text())
        # The two lists must agree before anything is dropped.
        write_advisories(advisories)
        (ROOT / EVIDENCE).write_text(python_exceptions("ADVISORY_EXCEPTIONS", advisories[:1]))
        try:
            drop_unused_advisories("aube", set())
        except SystemExit:
            pass
        else:
            raise AssertionError("dropped from lists that differ")

        # The kernel: the newest tag with a build, past a failed one; never a stable release.
        (ROOT / KERNEL).parent.mkdir(parents=True)
        (ROOT / KERNEL).write_text('{"tag": "v7.4-rc7"}\n')
        (ROOT / REPORTED).parent.mkdir(parents=True, exist_ok=True)
        (ROOT / REPORTED).write_text("linux_version!(7, 4, 0);\n")

        def mainline(*tags, built=()):
            def get(url):
                if url == f"{MAINLINE}/":
                    return "".join(f'<a href="{tag}/">' for tag in tags).encode()
                tag = url.split("/")[-3]
                if tag not in built:
                    raise urllib.error.HTTPError(url, 404, "", None, None)
                names = ("image-unsigned", "modules", "headers")
                return "".join(
                    f"{i:040x}  linux-{n}-7.5.0-1-generic_7.5.0-1.2_amd64.deb\n"
                    f"{i:064x}  linux-{n}-7.5.0-1-generic_7.5.0-1.2_amd64.deb\n"
                    for i, n in enumerate(names)
                ).encode()

            return get

        if bump_kernel(mainline("v7.3", "v7.3.9", "v7.4-rc7", "v7.4.1", "daily")) is not None:
            raise AssertionError("bumped to no newer tag")
        if bump_kernel(mainline("v7.4-rc7", "v7.4")) is not None:
            raise AssertionError("bumped to a tag without a build")
        title, body = bump_kernel(
            mainline("v7.4-rc7", "v7.4-rc10", "v7.4", "v7.5-rc1", built=("v7.4-rc10", "v7.4"))
        )
        base = f"{MAINLINE}/v7.4/amd64"
        if title != "chore(ci): bump the latest kernel to v7.4" or json.loads(
            (ROOT / KERNEL).read_text()
        ) != {
            "tag": "v7.4",
            "release": "7.5.0-1-generic",
            "debs": [
                {
                    "url": f"{base}/linux-{n}-7.5.0-1-generic_7.5.0-1.2_amd64.deb",
                    "sha256": f"{i:064x}",
                }
                for i, n in enumerate(("image-unsigned", "modules"))
            ],
        }:
            raise AssertionError(f"wrong kernel: {title}")
        if "still reports" in body:
            raise AssertionError("said that 7.4 is not the version of v7.4")
        _, body = bump_kernel(mainline("v7.5-rc1", built=("v7.5-rc1",)))
        if "still reports Linux 7.4." not in body:
            raise AssertionError("did not say that v7.5-rc1 is past the reported version")

        # A value that is not there exactly once stops the bump.
        try:
            replace_once("a a", "a", "b", "x")
        except SystemExit:
            pass
        else:
            raise AssertionError("replace_once accepted two matches")
    print("bump-pins: all tests passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("pin", nargs="?", choices=("toolchain", "rust-version", "kernel", *GUESTS))
    parser.add_argument("--body", type=Path, help="where to write the pull request body")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    if not args.pin:
        parser.error("name a pin, or pass --self-test")
    if args.pin == "toolchain":
        result = bump_toolchain()
    elif args.pin == "rust-version":
        result = bump_rust_version()
    elif args.pin == "kernel":
        result = bump_kernel()
    else:
        result = bump_guest(args.pin)
    if result is None:
        print(f"{args.pin} is already the latest", file=sys.stderr)
        return
    title, body = result
    if args.body:
        args.body.write_text(body + "\n")
    print(title)


if __name__ == "__main__":
    main()
