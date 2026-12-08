#!/usr/bin/env python3
"""Make a platform wheel of asclepius from the `py3-none-any` wheel that `uv build --wheel` writes.

    python3 scripts/retag-wheel.py WHEEL PLATFORM_TAG OUTDIR

The wheel holds the signer program, which runs on one platform only. So a published wheel must name
its platform: pip and uv then install it only there. This script checks the program in the wheel
(present, executable, and equal to the digest file beside it), writes the platform tags and
`Root-Is-Purelib: false` into the WHEEL file, and corrects its line in RECORD. Each other member is
copied unchanged, with its mode. It prints the path of the new wheel.

Exit 1 with one line: a check failed. Exit 2: wrong usage. Only the standard library is used.
"""
from __future__ import annotations

import base64
import hashlib
import re
import sys
import zipfile
from pathlib import Path

# The platforms of the signer program. A static Go program needs no C library, so one Linux file
# serves glibc (manylinux) and musl (musllinux). Go 1.27 writes macOS 13 as the minimum system.
ALLOWED = {"manylinux2014_x86_64.musllinux_1_1_x86_64", "manylinux2014_aarch64.musllinux_1_1_aarch64",
           "macosx_13_0_arm64"}
PROGRAM = "asclepius/_bin/asclepius-signer"
DIGEST = "asclepius/_bin/SIGNER.sha256"


def fail(message: str) -> None:
    print(f"retag-wheel: {message}", file=sys.stderr)
    sys.exit(1)


def record_line(name: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return f"{name},sha256={digest},{len(data)}"


def main(argv: list[str]) -> None:
    if len(argv) != 3:
        print("usage: retag-wheel.py WHEEL PLATFORM_TAG OUTDIR", file=sys.stderr)
        sys.exit(2)
    source, tag, outdir = Path(argv[0]), argv[1], Path(argv[2])
    match = re.fullmatch(r"(?P<stem>[A-Za-z0-9_.]+-[A-Za-z0-9_.]+)-py3-none-any\.whl", source.name)
    if not match:
        fail(f"{source.name} is not a py3-none-any wheel")
    if tag not in ALLOWED:
        fail(f"the platform tag {tag!r} is not a platform of the signer program")
    with zipfile.ZipFile(source) as wheel:
        names = wheel.namelist()
        if PROGRAM not in names or DIGEST not in names:
            fail(f"{source.name} has no signer program ({PROGRAM})")
        program = wheel.read(PROGRAM)
        if not program:
            fail(f"the signer program in {source.name} is empty")
        if (wheel.getinfo(PROGRAM).external_attr >> 16) & 0o111 != 0o111:
            fail(f"the signer program in {source.name} has no execute permission")
        if wheel.read(DIGEST).decode() != f"{hashlib.sha256(program).hexdigest()}  asclepius-signer\n":
            fail(f"the signer program in {source.name} does not have the digest of {DIGEST}")
        dist_info = f"{match.group('stem')}.dist-info"
        wheel_file, record_file = f"{dist_info}/WHEEL", f"{dist_info}/RECORD"
        lines = [ln for ln in wheel.read(wheel_file).decode().splitlines()
                 if ln and not ln.startswith(("Tag:", "Root-Is-Purelib:"))]
        lines.append("Root-Is-Purelib: false")
        lines += [f"Tag: py3-none-{part}" for part in tag.split(".")]
        new_wheel = ("\n".join(lines) + "\n\n").encode()
        record = [record_line(wheel_file, new_wheel) if ln.startswith(f"{wheel_file},") else ln
                  for ln in wheel.read(record_file).decode().splitlines()]
        new_record = ("\n".join(record) + "\n").encode()
        target = outdir / f"{match.group('stem')}-py3-none-{tag}.whl"
        if target.exists():
            fail(f"{target} exists")
        outdir.mkdir(parents=True, exist_ok=True)
        partial = target.with_name(target.name + ".partial")
        try:
            with zipfile.ZipFile(partial, "x", zipfile.ZIP_DEFLATED) as out:
                for info in wheel.infolist():
                    data = {wheel_file: new_wheel, record_file: new_record}.get(info.filename)
                    out.writestr(info, wheel.read(info.filename) if data is None else data)
            partial.rename(target)
        finally:
            if partial.exists():
                partial.unlink()
    print(target)


if __name__ == "__main__":
    main(sys.argv[1:])
