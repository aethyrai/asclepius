"""ML-DSA-65 (FIPS 204) keys, signatures and signature checks, through the signer program.

The tool does no ML-DSA arithmetic. The program `asclepius-signer` (signer/, Go) does it with the Go
Cryptographic Module v1.26.0, FIPS 140-3 certificate #5581. This module is the client: it finds the
program (two fixed places), checks that the file is the shipped one, asks the program what it is
(`info`), and then calls it. The tool gives the program the path of a secret key and never reads it.

No signer program (an install from the source tree, a platform with no program): each function
raises SignatureError with the reason. A scan needs no signer.
"""

from __future__ import annotations

import base64
import copy
import json
import os
import platform
import re
import shutil
import sys
from importlib.resources import files
from pathlib import Path

ALGORITHM = "ML-DSA-65"
PROGRAM = "asclepius-signer"
SECRET_KEY_BYTES = 32            # the seed
PUBLIC_KEY_BYTES = 1952
SIGNATURE_BYTES = 3309
OLD_SECRET_KEY_BYTES = 4032      # the expanded key that an earlier version wrote
_DIGEST_FILE = "_bin/SIGNER.sha256"
_INFO_KEYS = {"program", "program_version", "algorithm", "module", "module_version", "module_build",
              "certificate", "fips140_enabled", "release", "go_version", "platform", "ready", "reason"}
_NO_PROGRAM = (f"no signer program in this install: the commands that sign and verify need {PROGRAM}, which "
               f"comes with the asclepius package for Linux (x86-64, ARM64) and macOS on Apple silicon. An install "
               f"from the source tree has none (see signer/README.md)")


class SignatureError(Exception):
    """The tool cannot sign or verify: no signer program, a program that is not trusted, or a refusal."""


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


_ARCH = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}


def host_platform() -> str:
    """The platform of this machine in the form of the signer program: `linux/amd64`."""
    machine = platform.machine().lower()
    return f"{sys.platform}/{_ARCH.get(machine, machine)}"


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
        name = f"{PROGRAM}-{system}-{_ARCH.get(machine.lower(), '')}"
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
    if info["platform"] not in known["platforms"] or info["platform"] != host_platform():
        raise SignatureError(f"the signer program names a platform that is not supported or is not this machine: "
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
    if not dev_allowed():
        raise SignatureError("the signer program is a development build: it is for the tests of asclepius, and "
                             "not for real evidence")
    return info


def _checked() -> tuple[bytes, dict]:
    """The verified bytes of the signer program and its checked `info`. Raises SignatureError."""
    located = _located()
    if located is None or not located[0].is_file():
        raise SignatureError(_NO_PROGRAM)      # before any call that only a POSIX system has
    from . import _signerexec

    program = _signerexec.verified_bytes(located[0], located[1])
    code, out, err = _signerexec.run_program(program, ["info"], b"")
    if code != 0:
        raise SignatureError(f"the signer program failed: {_clean(err.decode('utf-8', 'replace')) or f'exit {code}'}")
    try:
        info = json.loads(out.decode("utf-8"))
    except ValueError:
        info = None
    return program, _check_info(info)


def signer_info() -> dict:
    """What the signer program of this install says about itself, after each check.

    Raises SignatureError when the install has no program, when the file is not the shipped one, or
    when the program is not an accepted, ready build.
    """
    return _checked()[1]


def available() -> bool:
    """True when this install has a signer program that passes each check."""
    try:
        signer_info()
    except SignatureError:
        return False
    return True


def dev_allowed() -> bool:
    """True only inside the test suite of asclepius: the variable ASCLEPIUS_DEV_SIGNER is exactly "1".
    Then the tool accepts a development build of the signer and its statements. No option sets it."""
    return os.environ.get("ASCLEPIUS_DEV_SIGNER") == "1"


_MODULE_KEYS = {"name", "version", "build", "certificate", "fips140_enabled", "release", "program", "platform"}
_PROGRAM_TEXT = re.compile(rf"{re.escape(PROGRAM)} \d{{1,4}}\.\d{{1,4}}\.\d{{1,4}}")


def module_form(module: object) -> tuple[str | None, str]:
    """What the `signer.module` block of a statement is: ("release", ""), ("development", ""), or
    (None, the reason that no version of this tool writes such a block).

    ONE rule for `asc verify` and for the exact schema of the tool's own output (ownreports.py).
    A release block names an accepted build and the certificate of that build. A development block
    names an accepted or a development build, no certificate, and `"release": false`.
    """
    known = _builds()
    if not isinstance(module, dict) or set(module) != _MODULE_KEYS:
        return None, "the module block of this statement is not valid"
    if module["name"] != known["module"] or module["version"] != known["module_version"]:
        return None, f"this statement names another module than {known['module']} {known['module_version']}"
    if module["fips140_enabled"] is not True:
        return None, "this statement says that FIPS 140-3 mode was off"
    if module["platform"] not in known["platforms"]:
        return None, "this statement names a platform that is not supported"
    if not isinstance(module["program"], str) or not _PROGRAM_TEXT.fullmatch(module["program"]):
        return None, "this statement names another signer program"
    certificates = {entry["build"]: entry["certificate"] for entry in known["accepted"]}
    development = [entry["build"] for entry in known["development"]]
    build, release, certificate = module["build"], module["release"], module["certificate"]
    if release is True and isinstance(build, str) and build in certificates:
        if certificate == certificates[build]:
            return "release", ""
        return None, "this statement does not name the certificate of its module build"
    if release is False and isinstance(build, str) and build in [*certificates, *development]:
        if certificate is None:
            return "development", ""
        return None, "this statement is from a development build and yet names a certificate"
    return None, "this statement names a module build that this version does not accept"


def module_block(info: dict) -> dict:
    """The `signer.module` block of a signed statement: what the signer program said about itself."""
    return {"name": info["module"], "version": info["module_version"], "build": info["module_build"],
            "certificate": info["certificate"], "fips140_enabled": info["fips140_enabled"],
            "release": info["release"], "program": f"{info['program']} {info['program_version']}",
            "platform": info["platform"]}


def _size(path: Path, what: str) -> int:
    """The size of a key file. A `stat` is not a read: the tool never reads a secret key."""
    try:
        return os.stat(path).st_size
    except OSError as e:
        raise SignatureError(f"cannot read {what} {path}: {e.strerror or e}") from e


def _refusal(code: int, err: bytes) -> SignatureError:
    return SignatureError(_clean(err.decode("utf-8", "replace")) or f"the signer program failed with exit {code}")


def keygen(secret_out: Path, public_out: Path) -> dict:
    """Make an ML-DSA-65 key pair in two new files. Returns the info of the signer program.

    The program writes the files: the secret key (the 32-byte seed, mode 0600) and the public key
    (1952 bytes). It does not replace a file, and it makes the two files or no file.
    """
    from . import _signerexec

    program, info = _checked()
    code, _out, err = _signerexec.run_program(
        program, ["keygen", "--secret-out", os.fspath(secret_out), "--public-out", os.fspath(public_out)], b"")
    if code != 0:
        raise _refusal(code, err)
    return info


def sign(secret_path: Path, message: bytes) -> tuple[bytes, dict]:
    """Sign `message` with the secret key file. Returns (signature, the info of the program that signed).

    The tool gives the program the PATH of the key. It does not read the key. The program gets the
    module build that the tool checked (`--expect-build`), and its answer must carry the same info:
    so the module that a statement names is the module that signed it.
    """
    from . import _signerexec

    program, info = _checked()
    size = _size(secret_path, "the secret key")
    if size == OLD_SECRET_KEY_BYTES:
        raise SignatureError(f"{secret_path}: this secret key was made by an earlier version: run `asc keygen` again")
    if size != SECRET_KEY_BYTES:
        raise SignatureError(f"{secret_path}: not an {ALGORITHM} key (a secret key file has {SECRET_KEY_BYTES} bytes)")
    code, out, err = _signerexec.run_program(
        program, ["sign", "--secret", os.fspath(secret_path), "--expect-build", info["module_build"]], message)
    if code != 0:
        raise _refusal(code, err)
    wrong = SignatureError("the answer of the signer program is not a signature from the program that the tool checked")
    try:
        answer = json.loads(out.decode("utf-8"))
        if not isinstance(answer, dict):
            raise wrong
        encoded = answer.pop("signature")
        if answer != info or not isinstance(encoded, str):
            raise wrong
        signature = base64.b64decode(encoded, validate=True)
    except (ValueError, AttributeError, KeyError) as e:
        raise wrong from e
    if len(signature) != SIGNATURE_BYTES:
        raise wrong
    return signature, info


def verify(public_path: Path, message: bytes, signature: bytes) -> bool:
    """True when `signature` is a valid ML-DSA-65 signature of `message` under the public key file.

    False for a signature that does not fit, and for a key or a signature of the wrong size. It raises
    SignatureError when the tool cannot verify (no signer program, a key file that it cannot read):
    "cannot verify" never looks like "not signed, and that is fine".
    """
    from . import _signerexec

    program, _info = _checked()
    if _size(public_path, "the public key") != PUBLIC_KEY_BYTES or len(signature) != SIGNATURE_BYTES:
        return False
    directory = _signerexec.private_directory("asclepius-verify-")       # the signature is public data
    try:
        signature_file = os.path.join(directory, "signature")
        with open(os.open(signature_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(signature)
        code, _out, err = _signerexec.run_program(
            program, ["verify", "--public", os.fspath(public_path), "--signature", signature_file], message)
    finally:
        shutil.rmtree(directory, ignore_errors=True)
    if code == 0:
        return True
    if code == 1:
        return False
    raise _refusal(code, err)
