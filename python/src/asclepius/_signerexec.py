"""Trust and run the signer program (`asclepius-signer`).

The program holds the path of a secret key, so the tool runs it only when it is the shipped file:

* **The digest of the package decides** (CWE-426). The caller gives the SHA-256 from the digest file
  of the package. Another file is refused, wherever it is.
* **The scanned tree gives no program.** The tool asks two fixed places and no other, so a file in
  the tree that it scans is never run. The tool can be installed INSIDE the tree (a virtual
  environment in the project directory): the digest decides, not the place.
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
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from .signing import SignatureError

MAX_PROGRAM_BYTES = 64 * 1024 * 1024
# The seals of a Linux memory file (linux/fcntl.h). Some Python builds do not name them in `fcntl`.
# The numbers are part of the Linux system call interface: F_ADD_SEALS, and the seals for seal,
# shrink, grow and write.
_F_ADD_SEALS = 1033
_SEALS = 0x0001 | 0x0002 | 0x0004 | 0x0008
# The flags of memfd_create (linux/memfd.h): close-on-exec, and "this file can be sealed". And the
# number of the system call on the two Linux machines that have a signer program.
_MFD_CLOEXEC = 0x0001
_MFD_ALLOW_SEALING = 0x0002
_MEMFD_CREATE_SYSCALL = {"x86_64": 319, "amd64": 319, "aarch64": 279, "arm64": 279}
TIMEOUT_SECONDS = 120.0


def _check_owner_and_mode(st: os.stat_result, what: str, path: Path, sticky_ok: bool) -> None:
    if st.st_uid not in (os.geteuid(), 0):
        raise SignatureError(f"the signer program is not safe to run: the owner of {what} {path} is not you and "
                             f"is not root")
    if st.st_mode & stat.S_IWOTH and not (sticky_ok and st.st_mode & stat.S_ISVTX):
        raise SignatureError(f"the signer program is not safe to run: other users can write {what} {path}")


def verified_bytes(path: Path, digest: str) -> bytes:
    """The bytes of the signer program at `path`, after each check. Raises SignatureError.

    `digest` is the SHA-256 that the package states for the program.
    """
    try:
        real = Path(path).resolve(strict=True)
        # O_NONBLOCK: an open of a named pipe must not wait for a writer (CWE-400). It has no effect
        # on a regular file, and the check below refuses each other kind of file.
        fd = os.open(real, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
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


def private_directory(prefix: str) -> str:
    """A new directory of mode 0700 in the temporary directory (it follows TMPDIR). The caller removes
    it. A temporary directory that cannot be written gives one line that names it and TMPDIR."""
    try:
        return tempfile.mkdtemp(prefix=prefix)
    except OSError as e:
        raise SignatureError(f"cannot make a private directory in the temporary directory {tempfile.gettempdir()} "
                             f"({e.strerror or e}): set TMPDIR to a directory that you can write") from e


def _run(argv: list[str], stdin: bytes, timeout: float, pass_fds: tuple[int, ...]) -> tuple[int, bytes, bytes]:
    try:
        # No shell. argv[0] is the tool's own copy of bytes that passed the digest of the package.
        done = subprocess.run(argv, input=stdin, capture_output=True, timeout=timeout, env={},  # noqa: S603
                              pass_fds=pass_fds)
    except subprocess.TimeoutExpired as e:
        raise SignatureError(f"the signer program did not answer in {timeout:g} seconds") from e
    return done.returncode, done.stdout, done.stderr


def _memfd_by_syscall(flags: int) -> int | None:
    """`memfd_create` through the C library, for a Python that has no `os.memfd_create` (the function
    is in `os` only when the C library of the Python BUILD had it). None: not this kind of machine."""
    number = _MEMFD_CREATE_SYSCALL.get(platform.machine().lower())
    if number is None:
        return None
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.syscall(number, b"asclepius-signer", flags)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "memfd_create failed")
    return int(fd)


def _memory_file() -> int | None:
    """A new, empty memory file that can be sealed (Linux), or None when this system gives none.
    Its descriptor is close-on-exec. The tests replace THIS function to take the way of the copy."""
    if sys.platform != "linux":
        return None
    flags = _MFD_CLOEXEC | _MFD_ALLOW_SEALING
    create = getattr(os, "memfd_create", None)
    try:
        return create("asclepius-signer", flags) if create is not None else _memfd_by_syscall(flags)
    except (OSError, AttributeError):       # AttributeError: a C library handle with no `syscall`
        return None


def _from_memory(program: bytes, args: list[str], stdin: bytes, timeout: float) -> tuple[int, bytes, bytes] | None:
    """Run the bytes from memory (Linux). None: this system cannot, and the caller uses a copy.

    The memory file is sealed after the write: no process can change, grow or shrink it, so the bytes
    that run are the bytes that the tool hashed. Its descriptor is close-on-exec: only the one child
    gets it (`pass_fds`).
    """
    fd = _memory_file()
    if fd is None:
        return None
    import fcntl  # POSIX only. A system with a memory file has it.

    try:
        try:
            with os.fdopen(os.dup(fd), "wb") as f:
                f.write(program)
            fcntl.fcntl(fd, _F_ADD_SEALS, _SEALS)
        except OSError:
            return None
        try:
            return _run([f"/proc/self/fd/{fd}", *args], stdin, timeout, (fd,))
        except (FileNotFoundError, PermissionError):
            return None     # no /proc, or a system that forbids a run from memory: the copy
        except OSError as e:
            raise SignatureError(f"cannot start the signer program: {e.strerror or e}") from e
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
    directory = private_directory("asclepius-signer-")
    try:
        copy = os.path.join(directory, "asclepius-signer")
        try:
            fd = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700)
            with os.fdopen(fd, "wb") as f:
                f.write(program)
        except OSError as e:
            raise SignatureError(f"cannot write to the temporary directory {os.path.dirname(directory)} "
                                 f"({e.strerror or e}): set TMPDIR to a directory that you can write") from e
        try:
            return _run([copy, *args], stdin, timeout, ())
        except OSError as e:
            if e.errno == errno.EACCES:
                raise SignatureError(
                    f"the temporary directory {os.path.dirname(directory)} does not allow programs to run "
                    f"(noexec), and this system gave no way to run the signer from memory: set TMPDIR to a "
                    f"directory that allows programs to run") from e
            raise SignatureError(f"cannot start the signer program: {e.strerror or e}") from e
    finally:
        shutil.rmtree(directory, ignore_errors=True)
