"""Post-quantum pack signing/verification using ML-DSA (NIST FIPS 204).

A pack's root of trust must outlive the tool, so the signature scheme is post-quantum:
**ML-DSA-65** (~192-bit security). Verification is the common operation (every scan that
opts into `--require-signature`); signing is a maintainer operation.

Backend: `dilithium-py` — pure Python, no compiled deps, air-gap friendly. It is the only backend
today and is NOT constant-time: fine for verification (public data), but keep maintainer signing on
a trusted, offline machine. Shipped as the optional `verify` extra (and bundled in the `.pyz`).
"""

from __future__ import annotations

import copy
import json
import os
import platform
import re
import sys
from importlib.resources import files
from pathlib import Path

ALGORITHM = "ML-DSA-65"
PROGRAM = "asclepius-signer"
_DIGEST_FILE = "_bin/SIGNER.sha256"
_INFO_KEYS = {"program", "program_version", "algorithm", "module", "module_version", "module_build",
              "certificate", "fips140_enabled", "release", "go_version", "platform", "ready", "reason"}
_NO_PROGRAM = (f"no signer program in this install: the commands that sign and verify need {PROGRAM}, which "
               f"comes with the asclepius package for Linux (x86-64, ARM64) and macOS on Apple silicon. An install "
               f"from the source tree has none (see signer/README.md)")


class SignatureError(Exception):
    """No ML-DSA backend available, or a signing/verification operation failed."""


# --- the signer program: where it is, and what it says about itself --------------------------------
def builds() -> dict:
    """The list of module builds that this version accepts (data/signer-builds.json). The Go test
    `TestBuildsFileEqualsTheConstants` holds the file equal to the constants of the signer program."""
    return copy.deepcopy(_builds())


def _builds() -> dict:
    global _BUILDS
    if _BUILDS is None:
        _BUILDS = json.loads(files("asclepius").joinpath("data/signer-builds.json").read_text(encoding="utf-8"))
    return _BUILDS


_BUILDS: dict | None = None


def _parse_digests(text: str) -> dict[str, str]:
    """The digest file of the package: lines `<sha256>  <file name>`, as `sha256sum` writes them."""
    digests: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r"([0-9a-f]{64})  (asclepius-signer(?:-[a-z0-9]+-[a-z0-9]+)?)", line)
        if not match or match.group(2) in digests:
            raise SignatureError(f"the digest file of the package ({_DIGEST_FILE}) has a line that is not valid")
        digests[match.group(2)] = match.group(1)
    return digests


def _candidates(package: Path, archive: Path | None, system: str, machine: str,
                digests: dict[str, str]) -> list[tuple[Path, str]]:
    """The two places of the program, and no other (CWE-426, CWE-427): inside the installed package, or
    beside the single-file binary under the name of the platform. Each with the digest that the
    package states for it."""
    if archive is None:
        name, path = PROGRAM, package / "_bin" / PROGRAM
    else:
        arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine.lower(), "")
        name = f"{PROGRAM}-{system}-{arch}"
        path = archive.parent / name
    return [(path, digests[name])] if name in digests else []


def _located() -> tuple[Path, str] | None:
    """Where the signer program of this install is, and its digest from the package. None: no program.

    This function takes no input from outside: no option, no variable, no search path. The tests
    replace THIS function, and no other, to put a stand-in program in place.
    """
    package = Path(__file__).resolve().parent
    loader_archive = getattr(__spec__.loader, "archive", None) if __spec__ is not None else None
    archive = Path(loader_archive).resolve() if loader_archive else None
    resource = files("asclepius").joinpath(_DIGEST_FILE)
    if not resource.is_file():
        return None
    found = _candidates(package, archive, sys.platform, platform.machine(),
                        _parse_digests(resource.read_text(encoding="utf-8")))
    return found[0] if found else None


def signer_path() -> Path | None:
    """The path of the signer program of this install, or None."""
    located = _located()
    return located[0] if located and located[0].is_file() else None


def _clean(text: str) -> str:
    """One line with no control character: text of the program goes to a terminal."""
    return "".join(ch if ch.isprintable() else " " for ch in " ".join(text.split()))[:300]


def _check_info(info: object) -> dict:
    """The answer of `info` must be the object of a signer that this version accepts."""
    known = _builds()
    if not isinstance(info, dict):
        raise SignatureError("the answer of the signer program is not a JSON object")
    if set(info) != _INFO_KEYS:
        odd = sorted(set(info) ^ _INFO_KEYS)
        raise SignatureError(f"the answer of the signer program does not have the expected keys: {_clean(str(odd))}")
    if info["program"] != PROGRAM:
        raise SignatureError(f"the signer program gives another program name: {_clean(str(info['program']))}")
    if info["algorithm"] != ALGORITHM:
        raise SignatureError(f"the signer program does not use {ALGORITHM}: {_clean(str(info['algorithm']))}")
    if info["module"] != known["module"] or info["module_version"] != known["module_version"]:
        raise SignatureError(f"the signer program has another module: {_clean(str(info['module']))} "
                             f"{_clean(str(info['module_version']))}, and this version needs {known['module']} "
                             f"{known['module_version']}")
    if info["ready"] is not True:
        raise SignatureError(f"the signer program is not ready: {_clean(str(info['reason'])) or 'no reason given'}")
    if info["fips140_enabled"] is not True:
        raise SignatureError("the signer program says that FIPS 140-3 mode is off")
    if info["platform"] not in known["platforms"]:
        raise SignatureError(f"the signer program runs on a platform that is not supported: "
                             f"{_clean(str(info['platform']))}")
    build = info["module_build"]
    certificates = {entry["build"]: entry["certificate"] for entry in known["accepted"]}
    development = [entry["build"] for entry in known["development"]]
    if info["release"] is True:
        if build not in certificates:
            raise SignatureError(f"the signer program is a build of {_clean(str(build))}: this version accepts "
                                 f"{', '.join(certificates)}")
        if info["certificate"] != certificates[build]:
            raise SignatureError(f"the signer program does not name the certificate of its build "
                                 f"({certificates[build]})")
        return info
    if info["release"] is not False or build not in [*certificates, *development]:
        raise SignatureError(f"the signer program is a build of {_clean(str(build))}: this version accepts "
                             f"{', '.join(certificates)}")
    if info["certificate"] is not None:
        raise SignatureError("the signer program is a development build and yet names a certificate")
    if os.environ.get("ASCLEPIUS_DEV_SIGNER") != "1":
        raise SignatureError("the signer program is a development build: it is for the tests of asclepius, and "
                             "not for real evidence")
    return info


def _checked(scan_roots: tuple[str, ...]) -> tuple[bytes, dict]:
    """The verified bytes of the signer program and its checked `info`. Raises SignatureError."""
    from . import _signerexec

    located = _located()
    if located is None or not located[0].is_file():
        raise SignatureError(_NO_PROGRAM)
    program = _signerexec.verified_bytes(located[0], located[1], scan_roots)
    code, out, err = _signerexec.run_program(program, ["info"], b"")
    if code != 0:
        raise SignatureError(f"the signer program failed: {_clean(err.decode('utf-8', 'replace')) or f'exit {code}'}")
    try:
        info = json.loads(out.decode("utf-8"))
    except ValueError:
        info = None
    return program, _check_info(info)


def signer_info(scan_roots: tuple[str, ...] = ()) -> dict:
    """What the signer program of this install says about itself, after each check.

    Raises SignatureError when the install has no program, when the file is not the shipped one, or
    when the program is not an accepted, ready build. `scan_roots`: the paths that this run scans.
    """
    return _checked(scan_roots)[1]


def _dilithium():
    from dilithium_py.ml_dsa import ML_DSA_65  # type: ignore

    return ML_DSA_65


def available() -> bool:
    """True when this install has a signer program that passes each check."""
    try:
        signer_info()
    except SignatureError:
        return False
    return True


def _backend_available() -> bool:
    try:
        import dilithium_py.ml_dsa  # type: ignore  # noqa: F401

        return True
    except ImportError:
        return False


def _require_backend():
    if not _backend_available():
        raise SignatureError(
            "ML-DSA support is not installed: install asclepius with its 'verify' extra (dilithium-py), "
            "or use the asclepius.pyz binary, which bundles it"
        )
    return _dilithium()


def keygen() -> tuple[bytes, bytes]:
    """Generate an ML-DSA-65 keypair. Returns (public_key, secret_key). Maintainer op."""
    pk, sk = _require_backend().keygen()
    return pk, sk


def sign(secret_key: bytes, message: bytes) -> bytes:
    """Sign message bytes with an ML-DSA-65 secret key. Maintainer op."""
    return _require_backend().sign(secret_key, message)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an ML-DSA-65 signature. Returns False on any verification failure.

    Raises SignatureError only if no backend is installed (so callers can't silently
    treat 'cannot verify' as 'unsigned-but-fine' — that's the fail-closed contract).
    """
    backend = _require_backend()
    try:
        return bool(backend.verify(public_key, message, signature))
    except Exception:
        return False
