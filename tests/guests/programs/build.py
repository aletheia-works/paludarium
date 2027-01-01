"""Isolated fixed-revision guest build; no Git repository mutation."""

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tarfile
import time
import urllib.request

from evidence import (
    LICENSE_TEXTS,
    REGISTRY,
    brush_policy,
    coreutils_policy,
    digest,
    exceptions_locked,
    guest_policy,
    license_file_name,
    record_source_after,
    ripgrep_policy,
    snapshot,
    static_elf,
    tree_digest,
)

ROOT = pathlib.Path(__file__).resolve().parents[3]
HERE = pathlib.Path(__file__).resolve().parent


def command(args, cwd, log, env=None):
    with log.open("ab") as out:
        out.write(("COMMAND " + repr(args) + "\n").encode())
        subprocess.run(args, cwd=cwd, env=env, stdout=out, stderr=subprocess.STDOUT, check=True)


def retried(args, cwd, log, attempts=3):
    """Run a command that only downloads, trying again after a failure."""
    for attempt in range(1, attempts + 1):
        try:
            command(args, cwd, log)
            return
        except subprocess.CalledProcessError:
            if attempt == attempts:
                raise
            with log.open("ab") as out:
                out.write(f"FAILED, attempt {attempt} of {attempts}\n".encode())
            time.sleep(30 * attempt)


def deny(manifest, config):
    """cargo-deny's arguments for one lockfile and its policy."""
    return [
        "cargo",
        "deny",
        "--manifest-path",
        str(manifest),
        "--config",
        str(config),
        "--locked",
    ]


def retain_licenses(metadata, exceptions, directory):
    """Copy each excepted crate's full license text from its crates.io package."""
    licenses = directory / "licenses"
    licenses.mkdir(exist_ok=True)
    retained = {}
    for exception in exceptions:
        name, version = exception["crate"].split("@")
        packages = [
            p for p in metadata["packages"] if p["name"] == name and p["version"] == version
        ]
        if len(packages) != 1 or packages[0]["license"] != " OR ".join(exception["allow"]):
            raise ValueError(
                f"license exception crate identity/license mismatch: {exception['crate']}"
            )
        package = packages[0]
        if package["source"] != REGISTRY:
            raise ValueError(
                f"license exception crate not sourced from crates.io: {exception['crate']}"
            )
        file_name, required = LICENSE_TEXTS[exception["crate"]]
        text = (pathlib.Path(package["manifest_path"]).parent / file_name).read_bytes()
        if not all(part in text for part in required):
            raise ValueError(f"full license text missing: {exception['crate']}")
        license_file = licenses / license_file_name(exception)
        license_file.write_bytes(text)
        retained[exception["crate"]] = {"source": package["source"], "sha256": digest(license_file)}
    return retained


def fetch(source, name, repository, revision, directory):
    """Extract `repository` at `revision` to source/name, unless it is there.
    The archive is unpacked in a directory of its own, and must hold the one
    directory of that revision and nothing beside it."""
    upstream = source / name
    if not upstream.exists():
        archive = directory / f"{name}-source.tar.gz"
        urllib.request.urlretrieve(
            f"https://codeload.github.com/{repository}/tar.gz/{revision}", archive
        )
        # Beside where it goes, so that the move stays on one file system.
        unpacked = source / f"{name}-unpacked"
        shutil.rmtree(unpacked, ignore_errors=True)
        unpacked.mkdir()
        try:
            with tarfile.open(archive) as tar:
                tar.extractall(unpacked, filter="data")
            top = f"{repository.split('/')[1]}-{revision}"
            if [path.name for path in unpacked.iterdir()] != [top]:
                raise ValueError(f"the {name} archive does not hold exactly {top}")
            (unpacked / top).rename(upstream)
        finally:
            shutil.rmtree(unpacked, ignore_errors=True)
    return upstream


def fixed_source(upstream, name, lock):
    """Refuse a source tree of `name` that is not the one source-lock.json
    fixes: its Cargo.lock, then every file and link of it."""
    if digest(upstream / "Cargo.lock") != lock[name]["lock_sha256"]:
        raise ValueError(f"fixed {name} Cargo.lock mismatch")
    if tree_digest(upstream) != lock[name]["tree_sha256"]:
        raise ValueError(f"fixed {name} source tree mismatch")


def build(directory):
    directory.mkdir(parents=True, exist_ok=True)
    lock = json.loads((HERE / "source-lock.json").read_text())
    receipt = {
        "schema": 1,
        "exit": None,
        "toolchain": lock["toolchain"],
        "target": lock["target"],
        "aube": lock["aube"],
        "ripgrep": lock["ripgrep"],
        "coreutils": lock["coreutils"],
        "brush": lock["brush"],
        "binaries": {},
        "audits": {},
    }
    receipt_file = directory / "build-receipt.json"
    source = directory / "source"
    source.mkdir(exist_ok=True)
    upstream = source / "aube"
    ripgrep = source / "ripgrep"
    coreutils = source / "coreutils"
    brush = source / "brush"
    try:
        # cargo-deny's graph/config arguments are top-level options,
        # before `check`. Validate parsing before downloading/building guests.
        command(
            [*deny(HERE / "probe/Cargo.toml", ROOT / "deny.toml"), "--offline", "check", "--help"],
            ROOT,
            directory / "cli-dependencies.log",
        )
        fetch(source, "aube", "aubepkg/aube", lock["aube"]["revision"], directory)
        fixed_source(upstream, "aube", lock)
        exceptions_locked((upstream / "Cargo.lock").read_text(), lock["guest_advisory_exceptions"])
        fetch(source, "ripgrep", "BurntSushi/ripgrep", lock["ripgrep"]["revision"], directory)
        fixed_source(ripgrep, "ripgrep", lock)
        exceptions_locked((ripgrep / "Cargo.lock").read_text(), lock["ripgrep_advisory_exceptions"])
        fetch(source, "coreutils", "uutils/coreutils", lock["coreutils"]["revision"], directory)
        fixed_source(coreutils, "coreutils", lock)
        exceptions_locked(
            (coreutils / "Cargo.lock").read_text(), lock["coreutils_advisory_exceptions"]
        )
        fetch(source, "brush", "reubeno/brush", lock["brush"]["revision"], directory)
        fixed_source(brush, "brush", lock)
        exceptions_locked((brush / "Cargo.lock").read_text(), lock["brush_advisory_exceptions"])
        receipt["source_before"] = snapshot(upstream)
        receipt["ripgrep_source_before"] = snapshot(ripgrep)
        receipt["coreutils_source_before"] = snapshot(coreutils)
        receipt["brush_source_before"] = snapshot(brush)
        root_policy = (ROOT / "deny.toml").read_bytes()
        guest_config = directory / "aube-deny.toml"
        guest_config.write_bytes(
            guest_policy(
                root_policy,
                lock["guest_license_exceptions"],
                lock["guest_advisory_exceptions"],
            )
        )
        # Metadata fetches crates.io sources but does not compile or mutate
        # the upstream project. Retain each excepted crate's full license text.
        metadata = json.loads(
            subprocess.check_output(
                [
                    "cargo",
                    "+" + lock["toolchain"],
                    "metadata",
                    "--locked",
                    "--all-features",
                    "--manifest-path",
                    str(upstream / "Cargo.toml"),
                    "--format-version",
                    "1",
                ],
                text=True,
            )
        )
        receipt["license_policy"] = {
            "exceptions": lock["guest_license_exceptions"],
            "advisories": lock["guest_advisory_exceptions"],
            "root_config_sha256": hashlib.sha256(root_policy).hexdigest(),
            "guest_config_sha256": digest(guest_config),
            "licenses": retain_licenses(metadata, lock["guest_license_exceptions"], directory),
        }
        # coreutils keeps its own config: the root policy with only its
        # approved license and advisory exceptions.
        coreutils_config = directory / "coreutils-deny.toml"
        coreutils_config.write_bytes(
            coreutils_policy(
                root_policy,
                lock["coreutils_license_exceptions"],
                lock["coreutils_advisory_exceptions"],
            )
        )
        coreutils_metadata = json.loads(
            subprocess.check_output(
                [
                    "cargo",
                    "+" + lock["toolchain"],
                    "metadata",
                    "--locked",
                    "--all-features",
                    "--manifest-path",
                    str(coreutils / "Cargo.toml"),
                    "--format-version",
                    "1",
                ],
                text=True,
            )
        )
        receipt["coreutils_license_policy"] = {
            "exceptions": lock["coreutils_license_exceptions"],
            "advisories": lock["coreutils_advisory_exceptions"],
            "guest_config_sha256": digest(coreutils_config),
            "licenses": retain_licenses(
                coreutils_metadata, lock["coreutils_license_exceptions"], directory
            ),
        }
        # brush keeps its own config the same way.
        brush_config = directory / "brush-deny.toml"
        brush_config.write_bytes(
            brush_policy(
                root_policy,
                lock["brush_license_exceptions"],
                lock["brush_advisory_exceptions"],
            )
        )
        brush_metadata = json.loads(
            subprocess.check_output(
                [
                    "cargo",
                    "+" + lock["toolchain"],
                    "metadata",
                    "--locked",
                    "--all-features",
                    "--manifest-path",
                    str(brush / "Cargo.toml"),
                    "--format-version",
                    "1",
                ],
                text=True,
            )
        )
        receipt["brush_license_policy"] = {
            "exceptions": lock["brush_license_exceptions"],
            "advisories": lock["brush_advisory_exceptions"],
            "guest_config_sha256": digest(brush_config),
            "licenses": retain_licenses(
                brush_metadata, lock["brush_license_exceptions"], directory
            ),
        }
        # ripgrep keeps the root policy with only its approved advisory
        # exceptions; it needs no license exception.
        ripgrep_config = directory / "ripgrep-deny.toml"
        ripgrep_config.write_bytes(ripgrep_policy(root_policy, lock["ripgrep_advisory_exceptions"]))
        receipt["ripgrep_advisory_policy"] = {
            "advisories": lock["ripgrep_advisory_exceptions"],
            "guest_config_sha256": digest(ripgrep_config),
        }
        primer = directory / "empty-primer.rkyv.zst"
        primer.write_bytes(b"")
        cargo = ["cargo", "+" + lock["toolchain"]]
        subprocess.run([*cargo, "--version"], check=True)
        receipt["rustc"] = subprocess.check_output(
            ["rustc", "+" + lock["toolchain"], "--version"], text=True
        ).strip()
        receipt["cargo"] = subprocess.check_output([*cargo, "--version"], text=True).strip()
        # Audit every guest before any cross-compilation can fail on the host
        # linker; every advisory category remains mandatory. The RustSec
        # database is fetched once, and every guest is checked offline against
        # that same copy: the guests' configurations are the root policy with
        # their exceptions, so they name the same database. Each guest's
        # crates.io index entries are fetched before its check, so that a
        # yanked version is still found offline.
        retried(
            [*deny(HERE / "probe/Cargo.toml", ROOT / "deny.toml"), "fetch", "db"],
            ROOT,
            directory / "advisory-db-dependencies.log",
        )
        for name, manifest, config in [
            ("probe", HERE / "probe/Cargo.toml", ROOT / "deny.toml"),
            ("aube", upstream / "Cargo.toml", guest_config),
            ("ripgrep", ripgrep / "Cargo.toml", ripgrep_config),
            ("coreutils", coreutils / "Cargo.toml", coreutils_config),
            ("brush", brush / "Cargo.toml", brush_config),
        ]:
            log = directory / f"{name}-dependencies.log"
            retried([*deny(manifest, config), "fetch", "index"], ROOT, log)
            command([*deny(manifest, config), "--offline", "check"], ROOT, log)
            receipt["audits"][name] = 0
        for name, manifest, extra, binary_name in [
            ("probe", HERE / "probe/Cargo.toml", [], "paludarium-probe"),
            ("aube", upstream / "Cargo.toml", ["-p", "aube", "--bin", "aube"], "aube"),
            ("ripgrep", ripgrep / "Cargo.toml", ["-p", "ripgrep", "--bin", "rg"], "rg"),
            # The multicall binary, run as `coreutils <utility> ...`. stdbuf's
            # cdylib cannot be built for musl, so the musl feature set is used.
            (
                "coreutils",
                coreutils / "Cargo.toml",
                [
                    "-p",
                    "coreutils",
                    "--bin",
                    "coreutils",
                    "--no-default-features",
                    "--features",
                    "feat_os_unix_musl",
                ],
                "coreutils",
            ),
            ("brush", brush / "Cargo.toml", ["-p", "brush-shell", "--bin", "brush"], "brush"),
        ]:
            args = [
                *cargo,
                "build",
                "--release",
                "--locked",
                "--target",
                lock["target"],
                "--manifest-path",
                str(manifest),
                "--target-dir",
                str(directory / "targets" / name),
                *extra,
            ]
            env = dict(os.environ, AUBE_PRIMER_PATH=str(primer))
            command(args, ROOT, directory / f"{name}-build.log", env)
            shutil.copy2(
                directory / "targets" / name / lock["target"] / "release" / binary_name,
                directory / name,
            )
            static_elf((directory / name).read_bytes())
            receipt["binaries"][name] = {
                "sha256": digest(directory / name),
                "static_elf": True,
                "lock_sha256": digest(manifest.parent / "Cargo.lock"),
                "command": args,
            }
        receipt["exit"] = 0
    except Exception as error:
        receipt["exit"] = 1
        receipt["error"] = str(error)
        raise
    finally:
        try:
            record_source_after(upstream, receipt)
            record_source_after(ripgrep, receipt, "ripgrep_source")
            record_source_after(coreutils, receipt, "coreutils_source")
            record_source_after(brush, receipt, "brush_source")
        except Exception as error:
            receipt["exit"] = 1
            receipt["source_unchanged"] = False
            receipt["source_error"] = str(error)
        if (
            "license_policy" in receipt
            and digest(ROOT / "deny.toml") != receipt["license_policy"]["root_config_sha256"]
        ):
            receipt["exit"] = 1
            receipt["error"] = "root license policy changed during build"
        receipt_file.write_text(json.dumps(receipt, indent=2) + "\n")
    if receipt["exit"] != 0:
        raise ValueError(receipt.get("source_error", "guest build failed"))


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("directory")
    arguments = parser.parse_args()
    build(pathlib.Path(arguments.directory).resolve())
