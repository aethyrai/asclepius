"""Trust and run the signer program (`asclepius-signer`).

The program holds the path of a secret key, so the tool runs it only when it is the shipped file:

* **The digest of the package decides** (CWE-426). The caller gives the SHA-256 from the digest file
  of the package. Another file is refused, wherever it is.
* **Not inside the scanned tree.** The scanned tree is untrusted input.
* **Safe modes** (CWE-732). The real file is a regular file of the current user or of root, and other
  users cannot write it. The same for its directory, except a directory with the sticky bit (as
  `/tmp`), where another user cannot replace the file. A file that the group can write is accepted:
  `umask 0002` gives each file of a virtual environment that mode, the Python files of this tool
  included.
* **The tool runs the bytes that it hashed** (CWE-367). `verified_bytes` reads the file one time,
  through one descriptor. `run_program` runs those bytes: from memory on Linux (`memfd_create`, so a
  temporary directory that is mounted `noexec` does not matter), or from a copy in a private
  temporary directory. A swap of the file after the hash has no effect.
* **A cleared environment.** No variable of the caller reaches the program, so `GODEBUG=fips140=off`
  cannot switch its mode through the tool.
"""

from __future__ import annotations

import errno
import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

from .signing import SignatureError

MAX_PROGRAM_BYTES = 64 * 1024 * 1024
TIMEOUT_SECONDS = 120.0


def _inside(path: Path, root: str) -> bool:
    resolved = Path(os.path.realpath(root))
    return path == resolved or resolved in path.parents


def _check_owner_and_mode(st: os.stat_result, what: str, path: Path, sticky_ok: bool) -> None:
    if st.st_uid not in (os.geteuid(), 0):
        raise SignatureError(f"the signer program is not safe to run: the owner of {what} {path} is not you and "
                             f"is not root")
    if st.st_mode & stat.S_IWOTH and not (sticky_ok and st.st_mode & stat.S_ISVTX):
        raise SignatureError(f"the signer program is not safe to run: other users can write {what} {path}")


def verified_bytes(path: Path, digest: str, scan_roots: tuple[str, ...]) -> bytes:
    """The bytes of the signer program at `path`, after each check. Raises SignatureError.

    `digest` is the SHA-256 that the package states for the program. `scan_roots` are the paths that
    this run scans: a caller with no scan passes `()` in writing.
    """
    try:
        real = Path(path).resolve(strict=True)
        for root in scan_roots:
            if _inside(real, root):
                raise SignatureError(f"the signer program {real} is inside the scanned tree {root}: the tool does "
                                     f"not run a program from the tree that it scans")
        fd = os.open(real, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except OSError as e:
        raise SignatureError(f"cannot read the signer program {path}: {e.strerror or e}") from e
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SignatureError(f"the signer program {real} is not a regular file")
        _check_owner_and_mode(st, "the file", real, sticky_ok=False)
        _check_owner_and_mode(os.stat(real.parent), "the directory", real.parent, sticky_ok=True)
        if not st.st_mode & 0o111:
            raise SignatureError(f"the signer program {real} has no execute permission: run `chmod +x {real}`")
        if st.st_size > MAX_PROGRAM_BYTES:
            raise SignatureError(f"the signer program {real} is larger than {MAX_PROGRAM_BYTES} bytes")
        with os.fdopen(os.dup(fd), "rb") as f:
            data = f.read(MAX_PROGRAM_BYTES + 1)
    finally:
        os.close(fd)
    found = hashlib.sha256(data).hexdigest()
    if found != digest:
        raise SignatureError(f"the signer program {real} is not the file that this install shipped: its SHA-256 "
                             f"digest is {found}, and the package states {digest}")
    return data


def _run(argv: list[str], stdin: bytes, timeout: float, pass_fds: tuple[int, ...]) -> tuple[int, bytes, bytes]:
    try:
        # No shell. argv[0] is the tool's own copy of bytes that passed the digest of the package.
        done = subprocess.run(argv, input=stdin, capture_output=True, timeout=timeout, env={},  # noqa: S603
                              pass_fds=pass_fds)
    except subprocess.TimeoutExpired as e:
        raise SignatureError(f"the signer program did not answer in {timeout:g} seconds") from e
    return done.returncode, done.stdout, done.stderr


def _from_memory(program: bytes, args: list[str], stdin: bytes, timeout: float) -> tuple[int, bytes, bytes] | None:
    """Run the bytes from memory (Linux). None: this system cannot, and the caller uses a copy."""
    create = getattr(os, "memfd_create", None)
    if create is None:
        return None
    try:
        fd = create("asclepius-signer", 0)
    except OSError:
        return None
    try:
        with os.fdopen(os.dup(fd), "wb") as f:
            f.write(program)
        # no /proc (FileNotFoundError), or a system that forbids a run from memory (PermissionError)
        try:
            return _run([f"/proc/self/fd/{fd}", *args], stdin, timeout, (fd,))
        except (FileNotFoundError, PermissionError):
            return None
    finally:
        os.close(fd)


def run_program(program: bytes, args: list[str], stdin: bytes,
                timeout: float | None = None) -> tuple[int, bytes, bytes]:
    """Run the verified bytes of the signer. Returns (exit code, standard output, standard error).

    No shell, an empty environment, a time limit. Raises SignatureError when the program cannot start
    or does not answer in time. No copy of the program stays behind.
    """
    timeout = TIMEOUT_SECONDS if timeout is None else timeout
    answer = _from_memory(program, args, stdin, timeout)
    if answer is not None:
        return answer
    directory = tempfile.mkdtemp(prefix="asclepius-signer-")          # mode 0700, follows TMPDIR
    try:
        copy = os.path.join(directory, "asclepius-signer")
        fd = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700)
        with os.fdopen(fd, "wb") as f:
            f.write(program)
        try:
            return _run([copy, *args], stdin, timeout, ())
        except OSError as e:
            if e.errno == errno.EACCES:
                raise SignatureError(
                    f"the temporary directory {os.path.dirname(directory)} does not allow programs to run "
                    f"(noexec): set TMPDIR to a directory that does") from e
            raise SignatureError(f"cannot start the signer program: {e.strerror or e}") from e
    finally:
        shutil.rmtree(directory, ignore_errors=True)
