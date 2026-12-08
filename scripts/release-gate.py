#!/usr/bin/env python3
"""Check each file of a release before its checksums are written.

    python3 scripts/release-gate.py DIST [REFERENCES]

DIST holds what the release ships. The gate requires, and refuses each other state:
  - one signer program for each platform, with the SHA-256 that REFERENCES gives for it (default:
    signer/release-sha256.txt of this tree), so the release is the build that the tree records;
  - one wheel for each platform of the signer program, and no wheel for any platform (py3-none-any);
  - in each wheel, the signer program of its platform, byte for byte the shipped program file, with
    its digest beside it;
  - in each wheel, a sample statement (web/attestation.sample.json) from the RELEASE form of the
    signer: release true, the certified build and the certificate;
  - one source archive, with the Go source of the signer and no built program;
  - the single file asclepius.pyz with no program inside and the digest of each of the three
    shipped programs.
The signer jobs check the `info` of each program on its own platform, where it can run. Exit 1 with
one line: the first check that failed. Exit 2: wrong usage. Only the standard library is used.
"""
from __future__ import annotations

import hashlib
import json
import sys
import tarfile
import zipfile
from pathlib import Path

PLATFORMS = {"linux-amd64": "manylinux2014_x86_64.musllinux_1_1_x86_64",
             "linux-arm64": "manylinux2014_aarch64.musllinux_1_1_aarch64",
             "darwin-arm64": "macosx_13_0_arm64"}
CERTIFIED_BUILD = "v1.26.0-cd900eea"
CERTIFICATE = "CMVP #5581"
PROGRAM = "asclepius/_bin/asclepius-signer"
DIGEST = "asclepius/_bin/SIGNER.sha256"


def fail(message: str) -> None:
    print(f"release-gate: {message}", file=sys.stderr)
    sys.exit(1)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main(argv: list[str]) -> None:
    if len(argv) not in (1, 2):
        print("usage: release-gate.py DIST [REFERENCES]", file=sys.stderr)
        sys.exit(2)
    dist = Path(argv[0])
    reference_file = Path(argv[1]) if len(argv) == 2 else Path(__file__).resolve().parents[1] / "signer" / \
        "release-sha256.txt"
    references = dict(reversed(ln.split()) for ln in reference_file.read_text().splitlines()
                      if ln.strip() and not ln.startswith("#"))
    if not dist.is_dir():
        fail(f"{dist} is not a directory")
    wheels = sorted(dist.glob("*.whl"))
    if any(w.name.endswith("-py3-none-any.whl") for w in wheels):
        fail("a wheel for any platform (py3-none-any) must not ship: its program runs on one platform only")
    programs: dict[str, bytes] = {}
    for platform, tag in PLATFORMS.items():
        program_file = dist / f"asclepius-signer-{platform}"
        if not program_file.is_file():
            fail(f"the release has no signer program asclepius-signer-{platform}")
        programs[platform] = program_file.read_bytes()
        if sha(programs[platform]) != references.get(f"asclepius-signer-{platform}"):
            fail(f"asclepius-signer-{platform} has the SHA-256 {sha(programs[platform])}, and {reference_file.name} "
                 f"gives '{references.get(f'asclepius-signer-{platform}')}'")
        matching = [w for w in wheels if w.name.endswith(f"-py3-none-{tag}.whl")]
        if len(matching) != 1:
            fail(f"the release needs one wheel with the tag {tag}, and it has {len(matching)}")
        with zipfile.ZipFile(matching[0]) as wheel:
            names = wheel.namelist()
            if PROGRAM not in names or wheel.read(PROGRAM) != programs[platform]:
                fail(f"{matching[0].name} does not hold the shipped program asclepius-signer-{platform}")
            if wheel.read(DIGEST).decode() != f"{sha(programs[platform])}  asclepius-signer\n":
                fail(f"{matching[0].name} has a digest file that does not name its program")
            sample = "asclepius/web/attestation.sample.json"
            module = json.loads(wheel.read(sample))["signer"]["module"] if sample in names else {}
            if module.get("release") is not True or module.get("build") != CERTIFIED_BUILD \
                    or module.get("certificate") != CERTIFICATE:
                fail(f"the sample statement in {matching[0].name} is not from the release form of the signer")
    if len(wheels) != len(PLATFORMS):
        fail(f"the release has {len(wheels)} wheels: it needs one for each of the {len(PLATFORMS)} platforms")
    sdists = sorted(dist.glob("*.tar.gz"))
    if len(sdists) != 1:
        fail(f"the release needs one source archive, and it has {len(sdists)}")
    with tarfile.open(sdists[0]) as sdist:
        names = sdist.getnames()
    if any("/_bin/" in n or n.endswith("/_bin") for n in names):
        fail(f"the source archive {sdists[0].name} holds a built program")
    if not any(n.endswith("/signer/go.mod") for n in names):
        fail(f"the source archive {sdists[0].name} has no Go source of the signer")
    pyz = dist / "asclepius.pyz"
    if not pyz.is_file():
        fail("the release has no asclepius.pyz")
    with zipfile.ZipFile(pyz) as archive:
        if PROGRAM in archive.namelist():
            fail("asclepius.pyz holds a signer program: the program is a separate file beside it")
        lines = archive.read(DIGEST).decode() if DIGEST in archive.namelist() else ""
    want = "".join(f"{sha(programs[p])}  asclepius-signer-{p}\n" for p in sorted(PLATFORMS))
    if lines != want:
        fail("asclepius.pyz does not name the digest of each of the three shipped programs")
    print("release-gate: ok")


if __name__ == "__main__":
    main(sys.argv[1:])
