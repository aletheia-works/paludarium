"""Build receipt checks shared by observations and unit tests."""

import hashlib
import pathlib
import struct

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
# The guest binaries every build produces.
GUESTS = ("probe", "aube", "ripgrep", "coreutils", "brush")
# Guest-only license exceptions for the fixed aube source. Each crate's full
# license text is retained from its crates.io package: (file, required text).
LICENSE_EXCEPTIONS = [
    {"crate": "webpki-root-certs@1.0.10", "allow": ["CDLA-Permissive-2.0"]},
    {"crate": "option-ext@0.2.0", "allow": ["MPL-2.0"]},
]
LICENSE_TEXTS = {
    "webpki-root-certs@1.0.10": ("LICENSE", (b"Community Data License Agreement", b"2.1.")),
    "option-ext@0.2.0": ("LICENSE.txt", (b"Mozilla Public License Version 2.0",)),
    "notify@8.2.2": (
        "LICENSE-CC0",
        (b"Creative Commons CC0 1.0 Universal", b"Statement of Purpose"),
    ),
    "tiny-keccak@2.0.2": ("LICENSE", (b"CC0 1.0 Universal", b"Statement of Purpose")),
    "terminfo@0.9.0": ("LICENSE", (b"DO WHAT THE FUCK YOU WANT TO PUBLIC LICENSE", b"Version 2")),
    "colored@3.1.1": ("LICENSE", (b"Mozilla Public License Version 2.0",)),
    "indent@0.1.1": ("LICENSES/MPL-2.0.txt", (b"Mozilla Public License Version 2.0",)),
}
# The coreutils guest's only license exception, which the user allowed on
# 2026-10-22 for coreutils alone: notify, which uu_tail uses, is CC0-1.0.
# The coreutils audit uses the root policy with this one exception added.
COREUTILS_LICENSE_EXCEPTIONS = [{"crate": "notify@8.2.2", "allow": ["CC0-1.0"]}]
COREUTILS_LICENSE_SUFFIX = (
    b'\n[[licenses.exceptions]]\ncrate = "notify@8.2.2"\nallow = ["CC0-1.0"]\n'
)
# The brush guest's license exceptions, which the user allowed on 2026-10-23
# for brush alone: notify (through uu_tail) and tiny-keccak (through uu_env's
# rust-ini) are CC0-1.0, terminfo (brush-core) is WTFPL, and colored and
# indent, which only brush-shell's tests use, are MPL-2.0. The brush audit
# uses the root policy with these added.
BRUSH_LICENSE_EXCEPTIONS = [
    {"crate": "notify@8.2.2", "allow": ["CC0-1.0"]},
    {"crate": "tiny-keccak@2.0.2", "allow": ["CC0-1.0"]},
    {"crate": "terminfo@0.9.0", "allow": ["WTFPL"]},
    {"crate": "colored@3.1.1", "allow": ["MPL-2.0"]},
    {"crate": "indent@0.1.1", "allow": ["MPL-2.0"]},
]
BRUSH_LICENSE_SUFFIX = "".join(
    f'\n[[licenses.exceptions]]\ncrate = "{e["crate"]}"\nallow = ["{e["allow"][0]}"]\n'
    for e in BRUSH_LICENSE_EXCEPTIONS
).encode()
# What a guest's audit ignores for now, each approved by the user until the
# pinned release no longer locks the crate, with the reason its ignore entry
# gives: a RustSec advisory (`id`), or with no `id` the crate version being
# yanked. source-lock.json lists the same; scripts/bump-pins.py drops an entry
# from both when a release's Cargo.lock no longer has its crate.
# pin-project-lite 0.2.15 to 0.2.18 were yanked on 2026-12-02; the user allowed
# the yanked 0.2.17 on 2026-12-03 until it is no longer locked. Only coreutils
# still locks it (aube v2.11.3 locks 0.2.19, which is not yanked).
# serde, serde_core and serde_derive 1.0.229 were yanked later; they stay
# allowed the same way until ripgrep and coreutils lock 1.0.230.
# serde_json 1.0.151 (coreutils) and 1.0.154 (ripgrep) have three advisories
# filed on 2026-12-06; the user allowed them on 2026-12-11 until each locks 1.0.157.
# aube locks none of these any more, and has no exception left.
# brush 0.5.0 locks the yanked pin-project-lite 0.2.18, the yanked serde crates
# and serde_json 1.0.154; the user allowed these seven for brush alone on
# 2027-01-01, the same way.
ADVISORY_EXCEPTIONS = []
COREUTILS_ADVISORY_EXCEPTIONS = [
    {
        "crate": "pin-project-lite@0.2.17",
        "reason": "is yanked; locked through tokio",
    },
    {
        "crate": "serde@1.0.229",
        "reason": "is yanked",
    },
    {
        "crate": "serde_core@1.0.229",
        "reason": "is yanked; locked through serde",
    },
    {
        "crate": "serde_derive@1.0.229",
        "reason": "is yanked; locked through serde",
    },
    {
        "id": "RUSTSEC-2026-0649",
        "crate": "serde_json@1.0.151",
        "reason": "lets a RawValue from a Map skip JSON validation; fixed in 1.0.157",
    },
    {
        "id": "RUSTSEC-2026-0650",
        "crate": "serde_json@1.0.151",
        "reason": "can overflow the stack past the nesting limit; fixed in 1.0.157",
    },
    {
        "id": "RUSTSEC-2026-0659",
        "crate": "serde_json@1.0.151",
        "reason": "can give a non-UTF-8 error for a bool map key; fixed in 1.0.156",
    },
]
RIPGREP_ADVISORY_EXCEPTIONS = [
    {
        "crate": "serde@1.0.229",
        "reason": "is yanked",
    },
    {
        "crate": "serde_core@1.0.229",
        "reason": "is yanked; locked through serde",
    },
    {
        "crate": "serde_derive@1.0.229",
        "reason": "is yanked; locked through serde",
    },
    {
        "id": "RUSTSEC-2026-0649",
        "crate": "serde_json@1.0.154",
        "reason": "lets a RawValue from a Map skip JSON validation; fixed in 1.0.157",
    },
    {
        "id": "RUSTSEC-2026-0650",
        "crate": "serde_json@1.0.154",
        "reason": "can overflow the stack past the nesting limit; fixed in 1.0.157",
    },
    {
        "id": "RUSTSEC-2026-0659",
        "crate": "serde_json@1.0.154",
        "reason": "can give a non-UTF-8 error for a bool map key; fixed in 1.0.156",
    },
]
BRUSH_ADVISORY_EXCEPTIONS = [
    {
        "crate": "pin-project-lite@0.2.18",
        "reason": "is yanked",
    },
    {
        "crate": "serde@1.0.229",
        "reason": "is yanked",
    },
    {
        "crate": "serde_core@1.0.229",
        "reason": "is yanked; locked through serde",
    },
    {
        "crate": "serde_derive@1.0.229",
        "reason": "is yanked; locked through serde",
    },
    {
        "id": "RUSTSEC-2026-0649",
        "crate": "serde_json@1.0.154",
        "reason": "lets a RawValue from a Map skip JSON validation; fixed in 1.0.157",
    },
    {
        "id": "RUSTSEC-2026-0650",
        "crate": "serde_json@1.0.154",
        "reason": "can overflow the stack past the nesting limit; fixed in 1.0.157",
    },
    {
        "id": "RUSTSEC-2026-0659",
        "crate": "serde_json@1.0.154",
        "reason": "can give a non-UTF-8 error for a bool map key; fixed in 1.0.156",
    },
]
# The root policy's empty advisory ignore list, which the guest policy fills.
ROOT_IGNORE = b"ignore = []\n"
LICENSE_SUFFIX = (
    b'\n[[licenses.exceptions]]\ncrate = "webpki-root-certs@1.0.10"\nallow = ["CDLA-Permissive-2.0"]\n'
    b'\n[[licenses.exceptions]]\ncrate = "option-ext@0.2.0"\nallow = ["MPL-2.0"]\n'
)


def ignore_key(advisory):
    """What an ignore entry matches: the advisory, or the yanked crate version."""
    if "id" in advisory:
        return f'id = "{advisory["id"]}"'
    return f'crate = "{advisory["crate"]}"'


def advisory_ignore(advisories):
    """The ignore list of `advisories`. One that no crate matches any more
    fails the audit, so that a guest bump cannot leave a stale exception."""
    entries = "".join(
        f'  {{ {ignore_key(a)}, reason = "{a["crate"]} {a["reason"]}" }},\n' for a in advisories
    )
    return f'unused-ignored-advisory = "deny"\nignore = [\n{entries}]\n'.encode()


def exceptions_locked(cargo_lock, advisories):
    """Refuse an exception of `advisories` for a crate version that
    `cargo_lock`, the text of the guest's Cargo.lock, does not lock. An entry
    with an advisory's id is ignored by that id, for every version the advisory
    is about, so the version it was allowed for is checked here."""
    import tomllib

    locked = {
        f"{package['name']}@{package['version']}"
        for package in tomllib.loads(cargo_lock).get("package", [])
    }
    for advisory in advisories:
        if advisory["crate"] not in locked:
            raise ValueError(f"advisory exception for {advisory['crate']}, which is not locked")


def guest_policy(root_bytes, exceptions, advisories):
    """The root policy with the approved guest exceptions, and nothing else."""
    if exceptions != LICENSE_EXCEPTIONS:
        raise ValueError("unapproved guest license exception")
    if advisories != ADVISORY_EXCEPTIONS:
        raise ValueError("unapproved guest advisory exception")
    if root_bytes.count(ROOT_IGNORE) != 1:
        raise ValueError("root policy lacks one empty advisory ignore list")
    return root_bytes.replace(ROOT_IGNORE, advisory_ignore(advisories)) + LICENSE_SUFFIX


def coreutils_policy(root_bytes, exceptions, advisories):
    """The root policy with coreutils' approved exceptions, and nothing else."""
    if exceptions != COREUTILS_LICENSE_EXCEPTIONS:
        raise ValueError("unapproved coreutils license exception")
    if advisories != COREUTILS_ADVISORY_EXCEPTIONS:
        raise ValueError("unapproved coreutils advisory exception")
    if root_bytes.count(ROOT_IGNORE) != 1:
        raise ValueError("root policy lacks one empty advisory ignore list")
    return root_bytes.replace(ROOT_IGNORE, advisory_ignore(advisories)) + COREUTILS_LICENSE_SUFFIX


def ripgrep_policy(root_bytes, advisories):
    """The root policy with ripgrep's approved advisory exceptions, and nothing
    else: ripgrep needs no license exception."""
    if advisories != RIPGREP_ADVISORY_EXCEPTIONS:
        raise ValueError("unapproved ripgrep advisory exception")
    if root_bytes.count(ROOT_IGNORE) != 1:
        raise ValueError("root policy lacks one empty advisory ignore list")
    return root_bytes.replace(ROOT_IGNORE, advisory_ignore(advisories))


def brush_policy(root_bytes, exceptions, advisories):
    """The root policy with brush's approved exceptions, and nothing else."""
    if exceptions != BRUSH_LICENSE_EXCEPTIONS:
        raise ValueError("unapproved brush license exception")
    if advisories != BRUSH_ADVISORY_EXCEPTIONS:
        raise ValueError("unapproved brush advisory exception")
    if root_bytes.count(ROOT_IGNORE) != 1:
        raise ValueError("root policy lacks one empty advisory ignore list")
    return root_bytes.replace(ROOT_IGNORE, advisory_ignore(advisories)) + BRUSH_LICENSE_SUFFIX


def license_file_name(exception):
    name, version = exception["crate"].split("@")
    return f"{name}-{version}-{exception['allow'][0]}.txt"


def policy_receipt_valid(directory, receipt, root_bytes):
    policy = receipt["license_policy"]
    if policy["exceptions"] != LICENSE_EXCEPTIONS:
        raise ValueError("unapproved guest license exception")
    if policy["advisories"] != ADVISORY_EXCEPTIONS:
        raise ValueError("unapproved guest advisory exception")
    if hashlib.sha256(root_bytes).hexdigest() != policy["root_config_sha256"]:
        raise ValueError("root policy changed")
    config = directory / "aube-deny.toml"
    if config.read_bytes() != guest_policy(root_bytes, policy["exceptions"], policy["advisories"]):
        raise ValueError("guest config does not inherit exact root policy")
    if digest(config) != policy["guest_config_sha256"]:
        raise ValueError("guest config hash differs")
    if set(policy["licenses"]) != {e["crate"] for e in LICENSE_EXCEPTIONS}:
        raise ValueError("license text set differs")
    for exception in LICENSE_EXCEPTIONS:
        retained = policy["licenses"][exception["crate"]]
        if digest(directory / "licenses" / license_file_name(exception)) != retained["sha256"]:
            raise ValueError("license text hash differs")
        if retained["source"] != REGISTRY:
            raise ValueError("license exception crate is not from crates.io")
    coreutils = receipt["coreutils_license_policy"]
    if coreutils["exceptions"] != COREUTILS_LICENSE_EXCEPTIONS:
        raise ValueError("unapproved coreutils license exception")
    if coreutils["advisories"] != COREUTILS_ADVISORY_EXCEPTIONS:
        raise ValueError("unapproved coreutils advisory exception")
    config = directory / "coreutils-deny.toml"
    expected = coreutils_policy(root_bytes, coreutils["exceptions"], coreutils["advisories"])
    if config.read_bytes() != expected:
        raise ValueError("coreutils config does not inherit exact root policy")
    if digest(config) != coreutils["guest_config_sha256"]:
        raise ValueError("coreutils config hash differs")
    if set(coreutils["licenses"]) != {e["crate"] for e in COREUTILS_LICENSE_EXCEPTIONS}:
        raise ValueError("coreutils license text set differs")
    for exception in COREUTILS_LICENSE_EXCEPTIONS:
        retained = coreutils["licenses"][exception["crate"]]
        if digest(directory / "licenses" / license_file_name(exception)) != retained["sha256"]:
            raise ValueError("license text hash differs")
        if retained["source"] != REGISTRY:
            raise ValueError("license exception crate is not from crates.io")
    ripgrep = receipt["ripgrep_advisory_policy"]
    if ripgrep["advisories"] != RIPGREP_ADVISORY_EXCEPTIONS:
        raise ValueError("unapproved ripgrep advisory exception")
    config = directory / "ripgrep-deny.toml"
    if config.read_bytes() != ripgrep_policy(root_bytes, ripgrep["advisories"]):
        raise ValueError("ripgrep config does not inherit exact root policy")
    if digest(config) != ripgrep["guest_config_sha256"]:
        raise ValueError("ripgrep config hash differs")
    brush = receipt["brush_license_policy"]
    if brush["exceptions"] != BRUSH_LICENSE_EXCEPTIONS:
        raise ValueError("unapproved brush license exception")
    if brush["advisories"] != BRUSH_ADVISORY_EXCEPTIONS:
        raise ValueError("unapproved brush advisory exception")
    config = directory / "brush-deny.toml"
    if config.read_bytes() != brush_policy(root_bytes, brush["exceptions"], brush["advisories"]):
        raise ValueError("brush config does not inherit exact root policy")
    if digest(config) != brush["guest_config_sha256"]:
        raise ValueError("brush config hash differs")
    if set(brush["licenses"]) != {e["crate"] for e in BRUSH_LICENSE_EXCEPTIONS}:
        raise ValueError("brush license text set differs")
    for exception in BRUSH_LICENSE_EXCEPTIONS:
        retained = brush["licenses"][exception["crate"]]
        if digest(directory / "licenses" / license_file_name(exception)) != retained["sha256"]:
            raise ValueError("license text hash differs")
        if retained["source"] != REGISTRY:
            raise ValueError("license exception crate is not from crates.io")
    if receipt["audits"] != dict.fromkeys(GUESTS, 0):
        raise ValueError("full guest dependency audits did not pass")


def digest(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def json_source_lock():
    import json

    return json.loads(pathlib.Path(__file__).with_name("source-lock.json").read_text())


def static_elf(data):
    if len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01":
        raise ValueError("not ELF64 little endian")
    if struct.unpack_from("<H", data, 18)[0] != 62:
        raise ValueError("not x86-64")
    if struct.unpack_from("<H", data, 16)[0] not in (2, 3):
        raise ValueError("not executable or static PIE")
    offset = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    if size < 56 or count == 0 or offset + size * count > len(data):
        raise ValueError("invalid program headers")
    headers = [struct.unpack_from("<IIQQQQQQ", data, offset + i * size) for i in range(count)]
    types = [header[0] for header in headers]
    if 3 in types or 1 not in types:
        raise ValueError("interpreter or missing load segment")
    # Rust/musl static PIE uses PT_DYNAMIC for its own relocations. It is
    # static iff no external interpreter or DT_NEEDED library is required.
    for header in headers:
        if header[2] + header[5] > len(data):
            raise ValueError("segment extends outside binary")
        if header[0] != 2:
            continue
        start, length = header[2], header[5]
        if length == 0 or length % 16:
            raise ValueError("malformed dynamic table")
        terminated = False
        for position in range(start, start + length, 16):
            tag, _ = struct.unpack_from("<qQ", data, position)
            if tag == 1:
                raise ValueError("DT_NEEDED external library")
            if tag == 0:
                terminated = True
                break
        if not terminated:
            raise ValueError("unterminated dynamic table")
    return True


def validate(directory, receipt, lock=None):
    """Check the guests in `directory` against their receipt, and the receipt
    against `lock`: source-lock.json of this checkout unless one is given."""
    if receipt["exit"] != 0 or not receipt["source_unchanged"]:
        raise ValueError("build failure or modified upstream source")
    for name in GUESTS:
        binary = directory / name
        if digest(binary) != receipt["binaries"][name]["sha256"]:
            raise ValueError("binary hash differs")
        static_elf(binary.read_bytes())
    # The receipt comes with the binaries; what the guests are fixed to is in
    # the checkout.
    lock = json_source_lock() if lock is None else lock
    fixed = [name for name in GUESTS if name in lock]
    if any(receipt[key] != lock[key] for key in ("toolchain", "target", *fixed)) or any(
        receipt["binaries"][name]["lock_sha256"] != lock[name]["lock_sha256"] for name in fixed
    ):
        raise ValueError("the receipt is not of the fixed guests")
    root_bytes = (pathlib.Path(__file__).resolve().parents[3] / "deny.toml").read_bytes()
    policy_receipt_valid(directory, receipt, root_bytes)


def record_source_after(upstream, receipt, key="source"):
    if f"{key}_before" not in receipt:
        return
    receipt[f"{key}_after"] = snapshot(upstream)
    unchanged = receipt[f"{key}_after"] == receipt[f"{key}_before"]
    receipt["source_unchanged"] = receipt.get("source_unchanged", True) and unchanged
    if not unchanged:
        receipt["exit"] = 1
        receipt["source_error"] = "upstream source changed during build or audit"


def tree_digest(directory):
    """One hash of all of `directory`: each file by its path and content, each
    symbolic link by its path and text. Directories count only by what they
    hold. File modes and empty directories are not counted. A link counts by
    the text it has here; `scripts/bump-pins.py` gives the same for a
    release's archive as the build unpacks it. A name or a link's text with a
    line break is refused, so that no two trees give the same lines."""
    import os

    entries = []
    for root, directories, files in os.walk(directory):
        for name in [*directories, *files]:
            path = pathlib.Path(root, name)
            relative = path.relative_to(directory).as_posix()
            if "\n" in relative or (path.is_symlink() and "\n" in os.readlink(path)):
                raise ValueError(f"{relative!r} has a line break in its name or text")
            if path.is_symlink():
                entries.append(f"l {relative}\0{os.readlink(path)}\n")
            elif path.is_file():
                entries.append(f"f {relative}\0{digest(path)}\n")
            elif not path.is_dir():
                raise ValueError(f"{relative} is no file, link or directory")
    text = "".join(sorted(entries))
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()


def snapshot(directory):
    return {
        str(p.relative_to(directory)): digest(p)
        for p in sorted(directory.rglob("*"))
        if p.is_file()
    }
