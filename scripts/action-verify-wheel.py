#!/usr/bin/env python3
"""Check a downloaded wheel against the tree that the user pinned (the GitHub Action).

    python3 scripts/action-verify-wheel.py WHEEL PLATFORM ACTION_PATH

The checksum file of a release proves that a download is whole. It does not prove that the release
is the code of the ref that the user pinned: a person who can replace a release asset can replace
SHA256SUMS too. So the wheel must agree with the pinned tree, which that person cannot change:

  - each file of the wheel under asclepius/ is the file of ACTION_PATH/python/src/asclepius, byte for
    byte, and each Python file of that tree is in the wheel (the signer program aside);
  - the wheel holds nothing else than asclepius/ and its own .dist-info, and its entry points are the
    scripts of the tree;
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
    with zipfile.ZipFile(wheel_path) as wheel:
        names = [n for n in wheel.namelist() if not n.endswith("/")]
        dist_info = {n.split("/")[0] for n in names if n.split("/")[0].endswith(".dist-info")}
        if len(dist_info) != 1 or any(n.split("/")[0] not in ("asclepius", *dist_info) for n in names):
            stop(3, "the wheel holds files outside asclepius/ and its .dist-info")
        (info_dir,) = dist_info
        entry = f"{info_dir}/entry_points.txt"
        if entry not in names or {ln.strip() for ln in wheel.read(entry).decode().splitlines() if ln.strip()} != want_entry:
            stop(3, "the entry points of the wheel are not the scripts of the pinned tree")
        package = [n for n in names if n.startswith("asclepius/") and not n.startswith("asclepius/_bin/")]
        for name in package:
            local = tree / name[len("asclepius/"):]
            if not local.is_file() or local.read_bytes() != wheel.read(name):
                stop(3, f"{name} in the wheel is not the file of the pinned tree")
        in_wheel = set(package)
        for local in tree.rglob("*.py"):
            if "__pycache__" not in local.parts and f"asclepius/{local.relative_to(tree).as_posix()}" not in in_wheel:
                stop(3, f"the wheel has no {local.relative_to(tree)} of the pinned tree")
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
