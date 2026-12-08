"""How the tool finds, trusts and runs the signer program (CWE-426, CWE-427, CWE-732, CWE-367).

The file must be the shipped one (a digest inside the package), in one of two fixed places, with safe
modes, and outside the scanned tree. The tool runs the bytes that it hashed.
"""
import hashlib
import inspect
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import fake_signer
import pytest

from asclepius import _signerexec, signing

LINUX = sys.platform == "linux"


def _located(monkeypatch, program: Path, digest: str) -> None:
    """The ONE function that a test replaces: where the program is, and the digest of the package."""
    monkeypatch.setattr(signing, "_located", lambda: (program, digest))


# --- where the program is ------------------------------------------------------------------------------
def test_the_location_takes_no_input_from_outside(tmp_path, monkeypatch):
    assert list(inspect.signature(signing._located).parameters) == []
    assert list(inspect.signature(signing.signer_path).parameters) == []
    planted, _ = fake_signer.make(tmp_path / "planted")
    before = signing.signer_path()
    monkeypatch.setenv("PATH", f"{planted.parent}{os.pathsep}{os.environ['PATH']}")
    for name in ("ASCLEPIUS_SIGNER", "ASCLEPIUS_SIGNER_PATH", "SIGNER", "ASCLEPIUS_BIN"):
        monkeypatch.setenv(name, str(planted))
    monkeypatch.chdir(planted.parent)
    monkeypatch.setattr(sys, "argv", [str(planted), "attest", str(planted.parent)])
    assert signing.signer_path() == before
    package = Path(signing.__file__).resolve().parent
    assert before is None or before == package / "_bin" / "asclepius-signer"
    # the source of the two functions reads no environment variable and no argument list
    source = inspect.getsource(signing._located) + inspect.getsource(signing._candidates)
    assert "environ" not in source and "argv" not in source and "getcwd" not in source and "which" not in source


def test_the_two_places_and_no_other(tmp_path):
    package = tmp_path / "site-packages" / "asclepius"
    (package / "_bin").mkdir(parents=True)
    digests = {"asclepius-signer": "a" * 64, "asclepius-signer-linux-amd64": "b" * 64,
               "asclepius-signer-darwin-arm64": "c" * 64}
    # 1. inside the installed package
    assert signing._candidates(package, None, "linux", "x86_64", digests) == \
        [(package / "_bin" / "asclepius-signer", "a" * 64)]
    # 2. beside the single-file binary, by the name of the platform
    archive = tmp_path / "tools" / "asclepius.pyz"
    assert signing._candidates(archive / "asclepius", archive, "linux", "x86_64", digests) == \
        [(tmp_path / "tools" / "asclepius-signer-linux-amd64", "b" * 64)]
    assert signing._candidates(archive / "asclepius", archive, "darwin", "arm64", digests) == \
        [(tmp_path / "tools" / "asclepius-signer-darwin-arm64", "c" * 64)]
    # a platform with no program, and a package with no digest: no candidate
    assert signing._candidates(archive / "asclepius", archive, "darwin", "x86_64", digests) == []
    assert signing._candidates(archive / "asclepius", archive, "win32", "AMD64", digests) == []
    assert signing._candidates(package, None, "linux", "aarch64", {}) == []


def test_the_digest_file_of_the_package(tmp_path):
    text = f"{'a' * 64}  asclepius-signer\n{'b' * 64}  asclepius-signer-linux-arm64\n\n"
    assert signing._parse_digests(text) == {"asclepius-signer": "a" * 64, "asclepius-signer-linux-arm64": "b" * 64}
    for bad in ("not a digest  asclepius-signer\n", f"{'A' * 64}  asclepius-signer\n", f"{'a' * 64}  ../x\n",
                f"{'a' * 64}  asclepius-signer\n{'b' * 64}  asclepius-signer\n",
                f"{'a' * 64} asclepius-signer extra\n"):
        with pytest.raises(signing.SignatureError, match="SIGNER.sha256"):
            signing._parse_digests(bad)


def test_located_reads_the_digest_file_of_the_package(tmp_path, monkeypatch):
    """With no digest file the install has no program. With one, the place is inside the package."""
    monkeypatch.setattr(signing, "files", lambda name: tmp_path)
    assert signing._located() is None and signing.signer_path() is None
    (tmp_path / "_bin").mkdir()
    (tmp_path / "_bin" / "SIGNER.sha256").write_text(f"{'a' * 64}  asclepius-signer\n")
    package = Path(signing.__file__).resolve().parent
    assert signing._located() == (package / "_bin" / "asclepius-signer", "a" * 64)
    (tmp_path / "_bin" / "SIGNER.sha256").write_text(f"{'a' * 64}  asclepius-signer-plan9-386\n")
    assert signing._located() is None


def test_no_program_is_none_and_one_line(monkeypatch):
    monkeypatch.setattr(signing, "_located", lambda: None)
    assert signing.signer_path() is None and signing.available() is False
    with pytest.raises(signing.SignatureError) as e:
        signing.signer_info()
    message = str(e.value)
    assert "\n" not in message and "asclepius-signer" in message and "Traceback" not in message
    assert "linux" in message.lower() and "Apple silicon" in message


def test_a_located_file_that_is_absent_is_no_program(tmp_path, monkeypatch):
    _located(monkeypatch, tmp_path / "absent", "a" * 64)
    assert signing.signer_path() is None
    with pytest.raises(signing.SignatureError, match="no signer program"):
        signing.signer_info()


# --- the file must be the shipped one --------------------------------------------------------------------
def test_changed_program_is_refused(tmp_path):
    program, digest = fake_signer.make(tmp_path)
    assert _signerexec.verified_bytes(program, digest) == program.read_bytes()
    data = bytearray(program.read_bytes())
    data[-2] ^= 1
    program.write_bytes(bytes(data))
    with pytest.raises(signing.SignatureError, match="digest"):
        _signerexec.verified_bytes(program, digest)


def test_planted_programs_are_never_used(tmp_path, monkeypatch):
    """A program on PATH, in the current directory or in the scanned tree does not run: the tool asks
    one place, and the digest of the package decides."""
    real, digest = fake_signer.make(tmp_path / "package", record=str(tmp_path / "real.log"))
    planted, _ = fake_signer.make(tmp_path / "scanned", record=str(tmp_path / "planted.log"))
    _located(monkeypatch, real, digest)
    monkeypatch.setenv("PATH", f"{planted.parent}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.chdir(planted.parent)
    assert signing.signer_info()["program"] == "asclepius-signer"
    assert (tmp_path / "real.log").exists() and not (tmp_path / "planted.log").exists()
    # and a planted file at the place itself has another digest
    _located(monkeypatch, planted, digest)
    with pytest.raises(signing.SignatureError, match="digest"):
        signing.signer_info()
    assert not (tmp_path / "planted.log").exists()


def test_file_rules(tmp_path, monkeypatch):
    program, digest = fake_signer.make(tmp_path / "bin")
    ok = lambda p=program: _signerexec.verified_bytes(p, digest)           # noqa: E731
    program.chmod(0o775)                    # the group can write: umask 0002 gives each file that mode
    program.parent.chmod(0o775)
    assert ok()
    program.chmod(0o757)                    # others can write the file
    with pytest.raises(signing.SignatureError, match="other users can write"):
        ok()
    program.chmod(0o755)
    program.parent.chmod(0o757)             # others can write the directory
    with pytest.raises(signing.SignatureError, match="other users can write"):
        ok()
    program.parent.chmod(0o1777)            # as /tmp: others can add a file and cannot replace this one
    assert ok()
    program.parent.chmod(0o755)
    link = tmp_path / "link"                # a link to a good file: uv and pip link from their cache
    link.symlink_to(program)
    assert ok(link)
    with pytest.raises(signing.SignatureError, match="not a regular file"):
        _signerexec.verified_bytes(program.parent, digest)
    with pytest.raises(signing.SignatureError, match="cannot read"):
        _signerexec.verified_bytes(tmp_path / "absent", digest)
    # another owner: not the current user and not root
    real_fstat, real_stat = os.fstat, os.stat

    def other_owner(result):
        values = list(result)
        values[stat.ST_UID] = os.geteuid() + 4242
        return os.stat_result(values)

    monkeypatch.setattr(os, "fstat", lambda fd: other_owner(real_fstat(fd)))
    with pytest.raises(signing.SignatureError, match="owner"):
        ok()
    monkeypatch.setattr(os, "fstat", real_fstat)
    monkeypatch.setattr(os, "stat", lambda p, *a, **k: other_owner(real_stat(p, *a, **k)))
    with pytest.raises(signing.SignatureError, match="owner"):
        ok()


def test_a_program_of_root_is_accepted(tmp_path, monkeypatch):
    program, digest = fake_signer.make(tmp_path)
    real_fstat = os.fstat

    def root_owned(fd):
        values = list(real_fstat(fd))
        values[stat.ST_UID] = 0
        return os.stat_result(values)

    monkeypatch.setattr(os, "fstat", root_owned)
    assert _signerexec.verified_bytes(program, digest)


def test_no_execute_bit_names_chmod(tmp_path):
    program, digest = fake_signer.make(tmp_path)
    program.chmod(0o644)
    with pytest.raises(signing.SignatureError) as e:
        _signerexec.verified_bytes(program, digest)
    assert f"chmod +x {program}" in str(e.value)


def test_a_program_that_is_too_large_is_refused(tmp_path, monkeypatch):
    program, digest = fake_signer.make(tmp_path)
    monkeypatch.setattr(_signerexec, "MAX_PROGRAM_BYTES", 16)
    with pytest.raises(signing.SignatureError, match="larger"):
        _signerexec.verified_bytes(program, digest)


# --- the tool runs the bytes that it hashed -----------------------------------------------------------
def test_run_uses_the_hashed_bytes_not_the_file(tmp_path):
    program, digest = fake_signer.make(tmp_path, record=str(tmp_path / "good.log"))
    data = _signerexec.verified_bytes(program, digest)
    evil, _ = fake_signer.make(tmp_path / "evil", record=str(tmp_path / "evil.log"))
    os.replace(evil, program)                                    # the file is swapped after the hash
    code, out, _ = _signerexec.run_program(data, ["info"], b"")
    assert code == 0 and json.loads(out)["program"] == "asclepius-signer"
    assert (tmp_path / "good.log").exists() and not (tmp_path / "evil.log").exists()


def _private_tmp(tmp_path, monkeypatch) -> Path:
    tmp = tmp_path / "tmp"
    tmp.mkdir()
    monkeypatch.setenv("TMPDIR", str(tmp))
    import tempfile

    monkeypatch.setattr(tempfile, "tempdir", None)
    return tmp


@pytest.mark.skipif(not LINUX, reason="memfd is a Linux call")
def test_memfd_runs_with_a_tmpdir_that_cannot_execute(tmp_path, monkeypatch):
    """A temporary directory that is mounted noexec (STIG and CIS baselines): the program runs from
    memory, and no file is written to the temporary directory."""
    program, digest = fake_signer.make(tmp_path / "bin", record=str(tmp_path / "run.log"))
    tmp = _private_tmp(tmp_path, monkeypatch)
    tmp.chmod(0o500)                                             # no file can be made there
    try:
        code, out, _ = _signerexec.run_program(program.read_bytes(), ["info"], b"")
    finally:
        tmp.chmod(0o700)
    assert code == 0 and json.loads(out)["ready"] is True
    assert list(tmp.iterdir()) == []


def _no_memfd(monkeypatch) -> None:
    """Take the way of the copy: this system gives no memory file."""
    monkeypatch.setattr(_signerexec, "_memory_file", lambda: None)


def test_without_memfd_the_program_runs_from_a_private_copy(tmp_path, monkeypatch):
    """macOS, and a Linux with no memfd: a copy in a private directory, removed after the run."""
    program, _ = fake_signer.make(tmp_path / "bin")
    tmp = _private_tmp(tmp_path, monkeypatch)
    _no_memfd(monkeypatch)
    seen = {}
    real_run = subprocess.run

    def watch(argv, **kwargs):
        copy = Path(argv[0])
        seen.update(path=copy, mode=stat.S_IMODE(copy.stat().st_mode), data=copy.read_bytes(),
                    dir_mode=stat.S_IMODE(copy.parent.stat().st_mode))
        return real_run(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", watch)
    code, out, _ = _signerexec.run_program(program.read_bytes(), ["info"], b"")
    assert code == 0 and json.loads(out)["ready"] is True
    assert seen["path"].parent.parent == tmp and seen["dir_mode"] == 0o700 and seen["mode"] == 0o700
    assert seen["data"] == program.read_bytes()
    assert list(tmp.iterdir()) == []


@pytest.mark.skipif(not LINUX, reason="memfd is a Linux call")
@pytest.mark.parametrize("error", [FileNotFoundError(2, "no /proc"), PermissionError(13, "memfd is noexec")])
def test_proc_not_mounted_falls_to_the_copy(tmp_path, monkeypatch, error):
    program, _ = fake_signer.make(tmp_path / "bin")
    tmp = _private_tmp(tmp_path, monkeypatch)
    real_run = subprocess.run
    paths = []

    def run(argv, **kwargs):
        paths.append(argv[0])
        if argv[0].startswith("/proc/self/fd/"):
            raise error
        return real_run(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", run)
    code, out, _ = _signerexec.run_program(program.read_bytes(), ["info"], b"")
    assert code == 0 and json.loads(out)["ready"] is True
    assert paths[0].startswith("/proc/self/fd/") and Path(paths[1]).parent.parent == tmp
    assert list(tmp.iterdir()) == []


@pytest.mark.skipif(not LINUX, reason="memfd is a Linux call")
def test_memfd_create_refused_falls_to_the_copy(tmp_path, monkeypatch):
    program, _ = fake_signer.make(tmp_path / "bin")
    tmp = _private_tmp(tmp_path, monkeypatch)

    def refuse(*args):
        raise OSError(38, "Function not implemented")

    monkeypatch.setattr(os, "memfd_create", refuse, raising=False)
    assert _signerexec.run_program(program.read_bytes(), ["info"], b"")[0] == 0
    assert list(tmp.iterdir()) == []


@pytest.mark.skipif(not LINUX, reason="memfd is a Linux call")
def test_a_memory_file_that_cannot_be_sealed_falls_to_the_copy(tmp_path, monkeypatch):
    import fcntl

    program, _ = fake_signer.make(tmp_path / "bin")
    tmp = _private_tmp(tmp_path, monkeypatch)

    def refuse(*args):
        raise OSError(22, "Invalid argument")

    monkeypatch.setattr(fcntl, "fcntl", refuse)
    assert _signerexec.run_program(program.read_bytes(), ["info"], b"")[0] == 0
    assert list(tmp.iterdir()) == []


def test_noexec_copy_names_the_cause(tmp_path, monkeypatch):
    program, _ = fake_signer.make(tmp_path / "bin")
    tmp = _private_tmp(tmp_path, monkeypatch)
    _no_memfd(monkeypatch)

    def refuse(argv, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(subprocess, "run", refuse)
    with pytest.raises(signing.SignatureError) as e:
        _signerexec.run_program(program.read_bytes(), ["info"], b"")
    message = str(e.value)
    assert "does not allow programs to run (noexec)" in message and str(tmp) in message and "TMPDIR" in message
    assert "\n" not in message and list(tmp.iterdir()) == []


def test_another_start_error_is_one_line(tmp_path, monkeypatch):
    tmp = _private_tmp(tmp_path, monkeypatch)
    _no_memfd(monkeypatch)
    with pytest.raises(signing.SignatureError, match="cannot start the signer"):
        _signerexec.run_program(b"\x7fELF not a program", ["info"], b"")       # exec format error
    assert list(tmp.iterdir()) == []


def test_no_copy_is_left(tmp_path, monkeypatch):
    tmp = _private_tmp(tmp_path, monkeypatch)
    _no_memfd(monkeypatch)
    slow, _ = fake_signer.make(tmp_path / "slow", sleep=30)
    with pytest.raises(signing.SignatureError, match="did not answer in"):
        _signerexec.run_program(slow.read_bytes(), ["info"], b"", timeout=0.3)
    assert list(tmp.iterdir()) == []
    real_run = subprocess.run

    def interrupt(argv, **kwargs):
        assert Path(argv[0]).exists()
        raise KeyboardInterrupt

    monkeypatch.setattr(subprocess, "run", interrupt)
    with pytest.raises(KeyboardInterrupt):
        _signerexec.run_program(slow.read_bytes(), ["info"], b"")
    assert list(tmp.iterdir()) == []
    monkeypatch.setattr(subprocess, "run", real_run)


@pytest.mark.skipif(not LINUX, reason="memfd is a Linux call")
def test_a_time_limit_with_memfd_ends_the_program(tmp_path):
    slow, _ = fake_signer.make(tmp_path, sleep=30)
    with pytest.raises(signing.SignatureError, match="did not answer in"):
        _signerexec.run_program(slow.read_bytes(), ["info"], b"", timeout=0.3)


def test_environment_is_cleared(tmp_path, monkeypatch):
    """GODEBUG=fips140=off in the environment of the caller must not reach the program through the tool."""
    program, _ = fake_signer.make(tmp_path, record=str(tmp_path / "run.log"))
    monkeypatch.setenv("GODEBUG", "fips140=off")
    monkeypatch.setenv("GOFIPS140", "off")
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    monkeypatch.setenv("DYLD_INSERT_LIBRARIES", "/tmp/evil.dylib")
    code, _, _ = _signerexec.run_program(program.read_bytes(), ["sign", "--secret", "k"], b"the message")
    assert code == 0
    run = json.loads((tmp_path / "run.log").read_text())
    assert run["args"] == ["sign", "--secret", "k"] and bytes.fromhex(run["stdin"]) == b"the message"
    for name in ("GODEBUG", "GOFIPS140", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PATH", "HOME"):
        assert name not in run["env"], name


def test_the_answer_comes_back_as_it_is(tmp_path):
    program, _ = fake_signer.make(tmp_path, stdout="out", stderr="asclepius-signer: a reason\n", code=2)
    answer = _signerexec.run_program(program.read_bytes(), ["verify"], b"m")
    assert answer == (2, b"out", b"asclepius-signer: a reason\n")


# --- the info of the program ---------------------------------------------------------------------------
def _info_of(tmp_path, monkeypatch, **config) -> dict:
    program, digest = fake_signer.make(tmp_path / "bin", **config)
    _located(monkeypatch, program, digest)
    return signing.signer_info()


def test_info_of_a_release_program_is_accepted(tmp_path, monkeypatch):
    monkeypatch.delenv("ASCLEPIUS_DEV_SIGNER", raising=False)
    info = _info_of(tmp_path, monkeypatch)
    assert info == fake_signer.INFO and signing.available() is True
    assert info["platform"] == signing.host_platform()
    # a program that names another platform of the list is not the program of this machine
    for platform in signing.builds()["platforms"]:
        if platform != signing.host_platform():
            with pytest.raises(signing.SignatureError, match="platform"):
                _info_of(tmp_path / platform.replace("/", "-"), monkeypatch, info={"platform": platform})


BAD_INFO = {
    "another program": ({"program": "evil-signer"}, "program"),
    "another algorithm": ({"algorithm": "ML-DSA-44"}, "ML-DSA-65"),
    "another module": ({"module": "Some Other Module"}, "module"),
    "another module version": ({"module_version": "v1.0.0"}, "v1.26.0"),
    "not ready": ({"ready": False, "reason": "FIPS 140-3 mode is off"}, "FIPS 140-3 mode is off"),
    "FIPS mode off and yet ready": ({"fips140_enabled": False}, "FIPS 140-3 mode"),
    "unknown build": ({"module_build": "v1.26.0-00000000"}, "v1.26.0-00000000"),
    "the module version as the build": ({"module_build": "v1.26.0", "certificate": None}, "v1.26.0"),
    "a development build of another archive": ({"module_build": "v1.26.0", "certificate": None, "release": False},
                                               "v1.26.0"),
    "another certificate": ({"certificate": "CMVP #1"}, "certificate"),
    "no certificate": ({"certificate": None}, "certificate"),
    "another platform": ({"platform": "windows/amd64"}, "windows/amd64"),
    "a missing key": ({"ready": None}, "ready"),
}


@pytest.mark.parametrize("case", sorted(BAD_INFO))
def test_info_checks(case, tmp_path, monkeypatch):
    monkeypatch.delenv("ASCLEPIUS_DEV_SIGNER", raising=False)
    changes, text = BAD_INFO[case]
    with pytest.raises(signing.SignatureError) as e:
        _info_of(tmp_path, monkeypatch, info=changes)
    assert text in str(e.value) and "\n" not in str(e.value)
    program, digest = fake_signer.make(tmp_path / "again", info=changes)
    _located(monkeypatch, program, digest)
    assert signing.available() is False


def test_a_development_program_needs_the_variable(tmp_path, monkeypatch):
    monkeypatch.delenv("ASCLEPIUS_DEV_SIGNER", raising=False)
    with pytest.raises(signing.SignatureError, match="development build") as e:
        _info_of(tmp_path / "a", monkeypatch, info=fake_signer.DEV)
    assert "ASCLEPIUS_DEV_SIGNER" not in str(e.value)        # the message does not teach the way around
    for value in ("0", "true", "yes", ""):
        monkeypatch.setenv("ASCLEPIUS_DEV_SIGNER", value)
        with pytest.raises(signing.SignatureError, match="development build"):
            _info_of(tmp_path / f"v{value}", monkeypatch, info=fake_signer.DEV)
    monkeypatch.setenv("ASCLEPIUS_DEV_SIGNER", "1")
    info = _info_of(tmp_path / "b", monkeypatch, info=fake_signer.DEV)
    assert info["release"] is False and info["certificate"] is None
    # the variable does not open another door: a development program that names a certificate, or a
    # development program of the certified archive that says release true with another build
    with pytest.raises(signing.SignatureError, match="certificate"):
        _info_of(tmp_path / "c", monkeypatch, info={**fake_signer.DEV, "certificate": "CMVP #5581"})
    with pytest.raises(signing.SignatureError):
        _info_of(tmp_path / "d", monkeypatch, info={"module_build": "v1.0.0-c2097c7c", "release": False,
                                                    "certificate": None})


@pytest.mark.parametrize("config, text", [
    ({"stdout": "not json\n"}, "not a JSON object"),
    ({"stdout": "[1]\n"}, "not a JSON object"),
    ({"stdout": json.dumps({**fake_signer.INFO, "extra": 1}) + "\n"}, "extra"),
    ({"stdout": json.dumps({k: v for k, v in fake_signer.INFO.items() if k != "reason"}) + "\n"}, "reason"),
    ({"code": 2, "stdout": "", "stderr": "asclepius-signer: broken\n\x1b[31mmore"}, "broken"),
    ({"stdout": "\xff\xfe"}, "not a JSON object"),
])
def test_an_answer_that_is_not_the_info_object(config, text, tmp_path, monkeypatch):
    with pytest.raises(signing.SignatureError) as e:
        _info_of(tmp_path, monkeypatch, **config)
    assert text in str(e.value) and "\n" not in str(e.value) and "\x1b" not in str(e.value)


# --- the list of builds ---------------------------------------------------------------------------------
def test_builds_is_the_file_of_the_package():
    builds = signing.builds()
    assert builds["sign_with"] == "v1.26.0-cd900eea" and builds["algorithm"] == signing.ALGORITHM
    assert builds["accepted"] == [{"build": "v1.26.0-cd900eea", "certificate": "CMVP #5581"}]
    assert set(builds) == {"algorithm", "module", "module_version", "sign_with", "accepted", "platforms"}
    assert builds["platforms"] == ["linux/amd64", "linux/arm64", "darwin/arm64"]
    builds["accepted"].append({"build": "x"})                   # a caller cannot change the list
    assert len(signing.builds()["accepted"]) == 1


@pytest.mark.skipif(sys.version_info < (3, 11), reason="tomllib needs Python 3.11")
def test_the_builds_file_ships_in_the_package():
    import tomllib

    root = Path(__file__).resolve().parents[2]
    for name in ("python/pyproject.toml", "pyproject.toml"):
        data = tomllib.loads((root / name).read_text())["tool"]["setuptools"]["package-data"]["asclepius"]
        assert "data/signer-builds.json" in data, name


# --- the real program, when the install has one ---------------------------------------------------------
def test_the_real_program_passes_each_check(real_signer):
    program, digest = signing._located()
    assert program == Path(signing.__file__).resolve().parent / "_bin" / "asclepius-signer"
    assert hashlib.sha256(program.read_bytes()).hexdigest() == digest
    info = signing.signer_info()
    assert info == real_signer and info["ready"] is True and info["program"] == "asclepius-signer"
    assert (os.environ.get("ASCLEPIUS_DEV_SIGNER") == "1") == (info["release"] is False)
    assert signing.available() is True


def test_the_real_program_runs_from_the_copy_too(real_signer, tmp_path, monkeypatch):
    tmp = _private_tmp(tmp_path, monkeypatch)
    _no_memfd(monkeypatch)
    assert signing.signer_info() == real_signer
    assert list(tmp.iterdir()) == []


# --- findings of the review ---------------------------------------------------------------------------
def test_a_named_pipe_at_the_program_path_does_not_block(tmp_path):
    """A FIFO blocks an open for reading until a writer comes (CWE-400). The open must not wait."""
    import threading

    fifo = tmp_path / "asclepius-signer"
    os.mkfifo(fifo, 0o755)
    result = []

    def call():
        try:
            _signerexec.verified_bytes(fifo, "a" * 64)
        except signing.SignatureError as e:
            result.append(str(e))

    thread = threading.Thread(target=call, daemon=True)
    thread.start()
    thread.join(5)
    assert not thread.is_alive(), "verified_bytes waits on a named pipe"
    assert result and "not a regular file" in result[0]


def test_a_sticky_directory_of_another_user_is_refused(tmp_path, monkeypatch):
    """Mode 1777 is accepted only when the directory belongs to the user or to root: the owner of a
    sticky directory can rename each entry."""
    program, digest = fake_signer.make(tmp_path / "shared")
    program.parent.chmod(0o1777)
    assert _signerexec.verified_bytes(program, digest)
    real_stat = os.stat

    def other_owner(path, *args, **kwargs):
        result = real_stat(path, *args, **kwargs)
        if Path(os.fspath(path)) == program.parent:
            values = list(result)
            values[stat.ST_UID] = os.geteuid() + 4242
            return os.stat_result(values)
        return result

    monkeypatch.setattr(os, "stat", other_owner)
    with pytest.raises(signing.SignatureError, match="owner"):
        _signerexec.verified_bytes(program, digest)


@pytest.mark.skipif(not LINUX, reason="memfd is a Linux call")
def test_bytes_that_are_not_a_program_are_one_line_from_memory_too(tmp_path):
    with pytest.raises(signing.SignatureError, match="cannot start the signer program"):
        _signerexec.run_program(b"this is not a program", ["info"], b"")


def test_a_temporary_directory_that_cannot_be_written_is_one_line(tmp_path, monkeypatch):
    """A hardened machine: no run from memory, and a temporary directory that is read-only or full.
    Python tries other directories when TMPDIR cannot be written, so the tests refuse at the call."""
    import tempfile

    program, _ = fake_signer.make(tmp_path / "bin")
    tmp = _private_tmp(tmp_path, monkeypatch)
    _no_memfd(monkeypatch)
    real_mkdtemp = tempfile.mkdtemp

    def refuse(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(tempfile, "mkdtemp", refuse)
    for run in (lambda: _signerexec.run_program(program.read_bytes(), ["info"], b""),
                lambda: _signerexec.private_directory("x-")):
        with pytest.raises(signing.SignatureError) as e:
            run()
        assert str(tmp) in str(e.value) and "TMPDIR" in str(e.value) and "\n" not in str(e.value)

    def read_only(*args, **kwargs):               # the directory exists and no file can be made in it
        made = real_mkdtemp(*args, **kwargs)
        os.chmod(made, 0o500)
        return made

    monkeypatch.setattr(tempfile, "mkdtemp", read_only)
    with pytest.raises(signing.SignatureError) as e:
        _signerexec.run_program(program.read_bytes(), ["info"], b"")
    assert str(tmp) in str(e.value) and "TMPDIR" in str(e.value)
    for left in tmp.iterdir():
        left.chmod(0o700)
        left.rmdir()


@pytest.mark.skipif(not LINUX, reason="memfd is a Linux call")
def test_the_memory_copy_is_sealed_and_private_to_the_one_child(tmp_path, monkeypatch):
    """The bytes that run are the bytes that the tool hashed: no process can write the memory file, and
    no other child of the tool gets its descriptor."""
    program, _ = fake_signer.make(tmp_path)
    real_run = subprocess.run
    seen = {}

    def watch(argv, **kwargs):
        fd = int(argv[0].rsplit("/", 1)[1])
        seen["inheritable"] = os.get_inheritable(fd)
        try:
            os.write(fd, b"x")
            seen["write"] = "allowed"
        except OSError as e:
            seen["write"] = e.errno
        try:
            os.ftruncate(fd, 0)
            seen["truncate"] = "allowed"
        except OSError as e:
            seen["truncate"] = e.errno
        return real_run(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", watch)
    assert _signerexec.run_program(program.read_bytes(), ["info"], b"")[0] == 0
    import errno

    assert seen == {"inheritable": False, "write": errno.EPERM, "truncate": errno.EPERM}


def test_no_function_takes_a_scan_root():
    """The tool can be installed inside the tree that it scans (a virtual environment in the project
    directory, a CI workspace). The digest decides which file runs, not the place of the file."""
    for function in (signing.signer_info, signing.sign, signing.verify, _signerexec.verified_bytes):
        assert "scan_roots" not in inspect.signature(function).parameters, function.__name__


# --- the memory way on each Linux Python that the project supports ----------------------------------------
@pytest.mark.skipif(not LINUX, reason="memfd is a Linux call")
def test_linux_gives_a_memory_file_with_and_without_the_function_of_os(monkeypatch):
    """`os.memfd_create` exists only when the C library of the Python build had it. The Python 3.9
    that uv installs for Linux has none. The tool then makes the system call itself, so a temporary
    directory that is mounted noexec does not stop signing on that Python either."""
    import errno

    for present in (hasattr(os, "memfd_create"), False):
        if not present:
            monkeypatch.delattr(os, "memfd_create", raising=False)
        fd = _signerexec._memory_file()
        assert fd is not None, f"no memory file (os.memfd_create present: {present})"
        try:
            assert os.get_inheritable(fd) is False                      # close-on-exec
            import fcntl

            fcntl.fcntl(fd, _signerexec._F_ADD_SEALS, _signerexec._SEALS)      # it can be sealed
            with pytest.raises(OSError) as e:
                os.write(fd, b"x")
            assert e.value.errno == errno.EPERM
        finally:
            os.close(fd)


@pytest.mark.skipif(not LINUX, reason="memfd is a Linux call")
def test_a_python_with_no_memfd_function_still_runs_from_memory(tmp_path, monkeypatch):
    program, _ = fake_signer.make(tmp_path / "bin")
    tmp = _private_tmp(tmp_path, monkeypatch)
    monkeypatch.delattr(os, "memfd_create", raising=False)
    tmp.chmod(0o500)                                 # no copy can be made: only the memory way works
    paths = []
    real_run = subprocess.run
    monkeypatch.setattr(subprocess, "run", lambda argv, **k: paths.append(argv[0]) or real_run(argv, **k))
    try:
        code, out, _ = _signerexec.run_program(program.read_bytes(), ["info"], b"")
    finally:
        tmp.chmod(0o700)
    assert code == 0 and json.loads(out)["ready"] is True and paths[0].startswith("/proc/self/fd/")


def test_no_memory_file_on_another_system_or_machine(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    assert _signerexec._memory_file() is None
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.delattr(os, "memfd_create", raising=False)
    monkeypatch.setattr(_signerexec.platform, "machine", lambda: "riscv64")
    assert _signerexec._memory_file() is None            # no number for the system call: the copy


@pytest.mark.skipif(not LINUX, reason="memfd is a Linux call")
def test_a_system_call_that_fails_is_no_memory_file(monkeypatch):
    monkeypatch.delattr(os, "memfd_create", raising=False)
    monkeypatch.setattr(_signerexec, "_MFD_ALLOW_SEALING", 0x8000_0000)       # a flag that the kernel refuses
    assert _signerexec._memory_file() is None


@pytest.mark.skipif(not LINUX, reason="memfd is a Linux call")
def test_a_c_library_with_no_syscall_is_no_memory_file(monkeypatch):
    import ctypes

    monkeypatch.delattr(os, "memfd_create", raising=False)
    monkeypatch.setattr(ctypes, "CDLL", lambda *a, **k: object())       # a handle with no `syscall`
    assert _signerexec._memory_file() is None


# The tests of this file that run on Linux only: each is about the memory file, /proc or a seal. The
# way of the copy, the file rules and TMPDIR have tests that run on each system. A new Linux-only test
# must be added HERE, so a skip on macOS is a choice that a reviewer sees.
LINUX_ONLY = {
    "test_memfd_runs_with_a_tmpdir_that_cannot_execute", "test_proc_not_mounted_falls_to_the_copy",
    "test_memfd_create_refused_falls_to_the_copy", "test_a_memory_file_that_cannot_be_sealed_falls_to_the_copy",
    "test_a_time_limit_with_memfd_ends_the_program", "test_bytes_that_are_not_a_program_are_one_line_from_memory_too",
    "test_the_memory_copy_is_sealed_and_private_to_the_one_child",
    "test_linux_gives_a_memory_file_with_and_without_the_function_of_os",
    "test_a_python_with_no_memfd_function_still_runs_from_memory", "test_a_system_call_that_fails_is_no_memory_file",
    "test_a_c_library_with_no_syscall_is_no_memory_file"}


def test_the_tests_that_skip_on_macos_are_the_named_ones():
    module = sys.modules[__name__]
    marked = {name for name, function in vars(module).items()
              if name.startswith("test_") and any(
                  mark.name == "skipif" and mark.kwargs.get("reason") == "memfd is a Linux call"
                  for mark in getattr(function, "pytestmark", []))}
    assert marked == LINUX_ONLY
    # and no test of this file skips for another reason
    others = {name for name, function in vars(module).items() if name.startswith("test_") and any(
        mark.name in ("skip", "skipif") and mark.kwargs.get("reason") not in ("memfd is a Linux call",
                                                                             "tomllib needs Python 3.11")
        for mark in getattr(function, "pytestmark", []))}
    assert others == set()
