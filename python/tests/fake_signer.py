"""A stand-in for the signer program, for the error paths that the real program does not give.

`make(tmp_path, ...)` writes a small shell program that starts this file with one configuration file.
The tool runs a signer with an empty environment and, on Linux, from memory: so the stand-in takes
everything from the absolute paths inside the program text.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import sys
import time
from pathlib import Path

INFO = {"program": "asclepius-signer", "program_version": "0.2.0", "algorithm": "ML-DSA-65",
        "module": "Go Cryptographic Module", "module_version": "v1.26.0", "module_build": "v1.26.0-cd900eea",
        "certificate": "CMVP #5581", "fips140_enabled": True, "release": True, "go_version": "go1.27.5",
        "platform": "linux/amd64", "ready": True, "reason": ""}
_ARCH = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
# the platform of THIS machine: the tool refuses a program that names another one
INFO["platform"] = f"{sys.platform}/{_ARCH.get(platform.machine().lower(), platform.machine().lower())}"
DEV = {"certificate": None, "release": False}       # a development build: the same module, marked for the tests
# The module block of a statement (development form), for a test that builds a statement with no
# signer program: `cli._attestation_dict(..., module=fake_signer.MODULE)`.
MODULE = {"name": "Go Cryptographic Module", "version": "v1.26.0", "build": "v1.26.0-cd900eea", "certificate": None,
          "fips140_enabled": True, "release": False, "program": "asclepius-signer 0.2.0", "platform": "linux/amd64"}


def make(directory: Path, name: str = "asclepius-signer", **config) -> tuple[Path, str]:
    """Write a stand-in program. Returns its path and its SHA-256.

    config: info (changes to INFO), stdout (text in place of the answer), code (exit code), stderr,
    sleep (seconds before the answer), record (a file that gets the arguments, the environment and
    the standard input of each run).
    """
    directory.mkdir(parents=True, exist_ok=True)
    settings = directory / f"{name}.config.json"
    settings.write_text(json.dumps(config))
    program = directory / name
    program.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I "{Path(__file__).resolve()}" "{settings}" "$@"\n')
    program.chmod(0o755)
    return program, hashlib.sha256(program.read_bytes()).hexdigest()


def main(argv: list[str]) -> int:
    config = json.loads(Path(argv[1]).read_text())
    args = argv[2:]
    if config.get("record"):
        with open(config["record"], "a") as f:
            f.write(json.dumps({"args": args, "env": dict(os.environ), "argv0": argv[0],
                                "stdin": sys.stdin.buffer.read().hex() if args[:1] != ["info"] else ""}) + "\n")
    time.sleep(config.get("sleep", 0))
    if config.get("stderr"):
        sys.stderr.write(config["stderr"])
    if "stdout" in config:
        sys.stdout.write(config["stdout"])
    elif args[:1] == ["info"]:
        sys.stdout.write(json.dumps({**INFO, **config.get("info", {})}, separators=(",", ":")) + "\n")
    return int(config.get("code", 0))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
