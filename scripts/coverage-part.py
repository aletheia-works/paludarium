#!/usr/bin/env python3
"""Hands the core and workspace coverage of CI's two coverage parts to the job that adds them up.

    coverage-part.py pack core|workspace DIR
    coverage-part.py pack-objects core|workspace DIR
    coverage-part.py seal DIR
    coverage-part.py unpack core|workspace DIR...
    coverage-part.py check DIR...
    coverage-part.py --self-test

A part keeps in its DIR the profiles of its tests, merged into one file for each
gate it measures (`pack`): the first part for both, the second for the core. The
first also keeps the test binaries, which a report reads (`pack-objects`). Each takes what was written since its last run, and `seal`
notes the commit and the digest of each file. `check` fails unless every part,
every file of it and every case of diff_processes is there, once and of this
commit; `unpack` then puts a gate's files where `cargo llvm-cov report` looks.
"""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

TARGET = Path("target/llvm-cov-target")
# What processes-part.py writes, once a part's run of its cases passed.
CASES = "cases.json"
SEAL = "seal.json"
OBJECTS = ("core-objects.tar.zst", "workspace-objects.tar.zst")
# The files each part must bring. The second runs only cases of diff_processes,
# whose test binary the first builds too.
FILES = {
    1: {CASES, "core.profdata", "workspace.profdata", *OBJECTS},
    2: {CASES, "core.profdata"},
}


def digest(path):
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def profdata_tool():
    lines = subprocess.run(["rustc", "-vV"], check=True, stdout=subprocess.PIPE, text=True).stdout
    host = next(line.split()[1] for line in lines.splitlines() if line.startswith("host: "))
    root = subprocess.run(
        ["rustc", "--print", "sysroot"], check=True, stdout=subprocess.PIPE, text=True
    ).stdout.strip()
    return Path(root) / "lib/rustlib" / host / "bin/llvm-profdata"


def binaries():
    """The programs built for the tests, but not the build scripts, which no report reads."""
    return {
        str(path)
        for path in TARGET.rglob("*")
        if path.is_file()
        and not path.is_symlink()
        and os.access(path, os.X_OK)
        and not path.name.startswith(("build-script-", "build_script_"))
        and "incremental" not in path.parts
    }


def pack(gate, out):
    out.mkdir(parents=True, exist_ok=True)
    raw = sorted(TARGET.glob("*.profraw"))
    if not raw:
        raise SystemExit(f"no profiles for the {gate} gate")
    with tempfile.NamedTemporaryFile("w", suffix=".txt") as names:
        names.write("".join(f"{path}\n" for path in raw))
        names.flush()
        merged = out / f"{gate}.profdata"
        subprocess.run(
            [profdata_tool(), "merge", "-sparse", "-f", names.name, "-o", merged], check=True
        )
    for path in raw:
        path.unlink()
    print(f"{gate}: {len(raw)} profiles in {merged.stat().st_size} bytes")


def pack_objects(gate, out):
    known = out.parent / f"{out.name}-packed.txt"
    before = set(known.read_text().splitlines()) if known.exists() else set()
    new = sorted(binaries() - before)
    if not new:
        raise SystemExit(f"no test binaries for the {gate} gate")
    archive = out / f"{gate}-objects.tar.zst"
    subprocess.run(
        ["tar", "--zstd", "-cf", archive, "-T", "-"], input="\n".join(new), text=True, check=True
    )
    known.write_text("\n".join(sorted(before | set(new))))
    print(f"{gate}: {len(new)} binaries in {archive.stat().st_size} bytes")


def seal(out, commit):
    files = {path.name: digest(path) for path in sorted(out.iterdir()) if path.name != SEAL}
    (out / SEAL).write_text(json.dumps({"commit": commit, "files": files}, indent=1) + "\n")


def problems(folders, commit):
    """Why the parts in `folders` are not all of the coverage of `commit`."""
    found, every, ran = {}, None, []
    for folder in folders:
        try:
            sealed = json.loads((folder / SEAL).read_text())
            cases = json.loads((folder / CASES).read_text())
        except (OSError, ValueError) as error:
            return [f"{folder}: {error}"]
        part = cases["part"]
        if part not in FILES or part in found:
            return [f"{folder}: part {part} is not expected, or came twice"]
        found[part] = folder
        if sealed["commit"] != commit:
            return [f"part {part} is of commit {sealed['commit']}, not of {commit}"]
        present = {path.name for path in folder.iterdir()} - {SEAL}
        if present != FILES[part] or set(sealed["files"]) != FILES[part]:
            return [f"part {part} has {sorted(present)}, not {sorted(FILES[part])}"]
        for name, wanted in sealed["files"].items():
            if digest(folder / name) != wanted:
                return [f"part {part}: {name} is not the file that was sealed"]
        if every is None:
            every = cases["every"]
        if cases["every"] != every:
            return ["the parts list different cases"]
        ran += cases["ran"]
    if set(found) != set(FILES):
        return [f"only the parts {sorted(found)} of {sorted(FILES)} came"]
    if not every or sorted(ran) != sorted(every):
        return [f"{len(ran)} cases ran, {len(set(ran))} of them different, of {len(every)}"]
    return []


def unpack(gate, folders):
    TARGET.mkdir(parents=True, exist_ok=True)
    used = 0
    for number, folder in enumerate(folders):
        archive, profile = folder / f"{gate}-objects.tar.zst", folder / f"{gate}.profdata"
        if archive.exists():
            subprocess.run(["tar", "--zstd", "-xf", archive], check=True)
        if profile.exists():
            # cargo-llvm-cov merges the files of this extension; llvm-profdata tells
            # a merged profile from a raw one by its contents.
            (TARGET / f"{gate}-{number}.profraw").write_bytes(profile.read_bytes())
            used += 1
    if not used:
        raise SystemExit(f"no profiles for the {gate} gate")


def self_test():
    def write(root, part, ran, every="abcd", commit="c", skip=None):
        folder = root / f"part-{part}"
        folder.mkdir()
        for name in FILES[part] - {CASES, skip}:
            (folder / name).write_text(f"{part} {name}")
        cases = {"part": part, "every": list(every), "ran": list(ran)}
        (folder / CASES).write_text(json.dumps(cases))
        seal(folder, commit)
        return folder

    def judge(right, first, second, spoil=None, only=None):
        with tempfile.TemporaryDirectory() as root:
            folders = [write(Path(root), 1, **first), write(Path(root), 2, **second)]
            if spoil:
                spoil(folders)
            found = problems(folders[:only], "c")
            if (not found) != right:
                raise AssertionError(f"wrong judgement of {first}, {second}: {found}")

    one, two = {"ran": "acd"}, {"ran": "b"}
    judge(True, one, two)
    judge(False, one, two, only=1)
    judge(False, {"ran": "ac"}, two)
    judge(False, one, {"ran": "bc"})
    judge(False, one, {"ran": "b", "every": "abcde"})
    judge(False, one, {"ran": "b", "commit": "d"})
    for name in FILES[1] - {CASES}:
        judge(False, {**one, "skip": name}, two)
    judge(False, one, {**two, "skip": "core.profdata"})
    for name in (CASES, SEAL, "core.profdata"):
        judge(False, one, two, lambda folders, name=name: (folders[1] / name).unlink())
    judge(False, one, two, lambda folders: (folders[1] / "core.profdata").write_text("other"))
    judge(False, one, two, lambda folders: folders.__setitem__(1, folders[0]))
    print("coverage-part ready")


def main():
    arguments = sys.argv[1:]
    match arguments:
        case ["--self-test"]:
            self_test()
        case ["pack", ("core" | "workspace") as gate, out]:
            pack(gate, Path(out))
        case ["pack-objects", ("core" | "workspace") as gate, out]:
            pack_objects(gate, Path(out))
        case ["seal", out]:
            seal(Path(out), os.environ["GITHUB_SHA"])
        case ["check", _, *_]:
            found = problems([Path(name) for name in arguments[1:]], os.environ["GITHUB_SHA"])
            print("\n".join(found) or "every part and every case is there")
            return 1 if found else 0
        case ["unpack", ("core" | "workspace") as gate, _, *_]:
            unpack(gate, [Path(name) for name in arguments[2:]])
        case _:
            print(__doc__)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
