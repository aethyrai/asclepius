#!/usr/bin/env python3
"""Check a downloaded wheel against the tree that the user pinned (the GitHub Action).

    python3 scripts/action-verify-wheel.py WHEEL PLATFORM ACTION_PATH

The checksum file of a release proves that a download is whole. It does not prove that the release
is the code of the ref that the user pinned: a person who can replace a release asset can replace
SHA256SUMS too. So the wheel must agree with the pinned tree, which that person cannot change:

  - the files of the wheel under asclepius/ ARE the files of ACTION_PATH/python/src/asclepius: the
    same set (caches aside), each byte for byte. asclepius/_bin/ holds the signer program and its
    digest file, and nothing else;
  - the wheel holds nothing else than asclepius/ and asclepius_scan-<version of the tree>.dist-info,
    no member name two times, and its entry points are the scripts of the tree;
  - the signer program has the SHA-256 that ACTION_PATH/signer/release-sha256.txt gives for PLATFORM,
    and the digest file beside it names that value.

Exit 0: the wheel is the release of this tree. It prints the runtime dependencies of the tree, one
per line: install the wheel with --no-deps, then these. Exit 3: the Python code is not the code of
this tree (another ref): install from source. Exit 1: the code is this tree, and the signer program is
not the program that the tree records: a changed release. Exit 2: wrong usage.
"""
from __future__ import annotations

import hashlib
import re
import sys
import zipfile
from pathlib import Path

PROGRAM = "asclepius/_bin/asclepius-signer"
DIGEST = "asclepius/_bin/SIGNER.sha256"


def stop(code: int, message: str) -> None:
    print(f"action-verify-wheel: {message}", file=sys.stderr)
    sys.exit(code)


def section(text: str, name: str) -> list[str]:
    """The lines of one [section] of a pyproject file, as this project writes it."""
    lines, inside = [], False
    for line in text.splitlines():
        if line.startswith("["):
            inside = line.strip() == f"[{name}]"
        elif inside and line.strip() and not line.lstrip().startswith("#"):
            lines.append(line.strip())
    return lines


def main(argv: list[str]) -> None:
    if len(argv) != 3:
        print("usage: action-verify-wheel.py WHEEL PLATFORM ACTION_PATH", file=sys.stderr)
        sys.exit(2)
    wheel_path, platform, action = Path(argv[0]), argv[1], Path(argv[2])
    tree = action / "python" / "src" / "asclepius"
    pyproject = (action / "python" / "pyproject.toml").read_text()
    deps = re.search(r"^dependencies = \[(.*)\]$", pyproject, re.M)
    if not deps:
        stop(2, "the pinned tree has no one-line `dependencies` list")
    scripts = {line.split(" = ")[0]: line.split(" = ")[1].strip('"') for line in section(pyproject, "project.scripts")}
    want_entry = {"[console_scripts]"} | {f"{name} = {target}" for name, target in scripts.items()}
    references = dict(reversed(ln.split()) for ln in (action / "signer" / "release-sha256.txt").read_text().splitlines()
                      if ln.strip() and not ln.startswith("#"))
    version = re.search(r'^version = "([^"]+)"$', pyproject, re.M)
    with zipfile.ZipFile(wheel_path) as wheel:
        names = [n for n in wheel.namelist() if not n.endswith("/")]
        if len(names) != len(set(names)):
            stop(3, "the wheel has a member name two times")
        info_dir = f"asclepius_scan-{version.group(1) if version else '?'}.dist-info"
        if any(n.split("/")[0] not in ("asclepius", info_dir) for n in names):
            stop(3, f"the wheel holds files outside asclepius/ and {info_dir}")
        entry = f"{info_dir}/entry_points.txt"
        if entry not in names or {ln.strip() for ln in wheel.read(entry).decode().splitlines() if ln.strip()} != want_entry:
            stop(3, "the entry points of the wheel are not the scripts of the pinned tree")
        if sorted(n for n in names if n.startswith("asclepius/_bin/")) != [DIGEST, PROGRAM]:
            stop(3, "asclepius/_bin/ of the wheel holds other files than the signer program and its digest")
        package = {n[len("asclepius/"):] for n in names if n.startswith("asclepius/") and not n.startswith("asclepius/_bin/")}
        files = {f.relative_to(tree).as_posix() for f in tree.rglob("*")
                 if f.is_file() and "__pycache__" not in f.parts and f.suffix != ".pyc"
                 and f.relative_to(tree).parts[0] != "_bin"}
        if package != files:
            odd = sorted(package ^ files)[:3]
            stop(3, f"the files of the wheel are not the files of the pinned tree (for example {odd})")
        for name in sorted(package):
            if (tree / name).read_bytes() != wheel.read(f"asclepius/{name}"):
                stop(3, f"asclepius/{name} in the wheel is not the file of the pinned tree")
        want = references.get(f"asclepius-signer-{platform}")
        program = wheel.read(PROGRAM) if PROGRAM in names else b""
        got = hashlib.sha256(program).hexdigest()
        if not want or got != want:
            stop(1, f"the signer program in the wheel has the SHA-256 {got}, and the pinned tree records '{want}' "
                    f"for {platform} in signer/release-sha256.txt")
        if DIGEST not in names or wheel.read(DIGEST).decode() != f"{got}  asclepius-signer\n":
            stop(1, "the digest file in the wheel does not name the signer program")
    for spec in re.findall(r'"([^"]+)"', deps.group(1)):
        print(spec)


if __name__ == "__main__":
    main(sys.argv[1:])
