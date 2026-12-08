"""Keys, signatures and checks come from the signer program. The Python tool never reads a secret key."""
import base64
import json
import os
import stat
from pathlib import Path

import fake_signer
import pytest

from asclepius import cli, signing

# a rule pack that a scan can use
PACK = 'id: t\nname: T\ncrypto_indicators:\n  - {id: rsa, name: RSA, patterns: ["rsa"]}\n'


def _located(monkeypatch, program: Path, digest: str) -> None:
    monkeypatch.setattr(signing, "_located", lambda: (program, digest))


def _fake(tmp_path, monkeypatch, **config) -> Path:
    monkeypatch.delenv("ASCLEPIUS_DEV_SIGNER", raising=False)
    log = tmp_path / "fake" / "run.log"
    program, digest = fake_signer.make(tmp_path / "fake", record=str(log), **config)
    _located(monkeypatch, program, digest)
    return log


def _runs(log: Path) -> "list[dict]":
    return [json.loads(line) for line in log.read_text().splitlines()]


# --- the real program -------------------------------------------------------------------------------------
def test_keygen_sign_verify(keys):
    public, secret = keys
    assert secret.stat().st_size == 32 and stat.S_IMODE(secret.stat().st_mode) == 0o600
    assert public.stat().st_size == 1952
    signature, info = signing.sign(secret, b"the evidence")
    assert len(signature) == 3309 and info == signing.signer_info()
    assert signing.verify(public, b"the evidence", signature) is True
    assert signing.verify(public, b"the evidence.", signature) is False
    changed = bytearray(signature)
    changed[7] ^= 1
    assert signing.verify(public, b"the evidence", bytes(changed)) is False


def test_verify_is_false_for_input_that_is_not_a_key_or_a_signature(keys, tmp_path):
    public, secret = keys
    signature, _ = signing.sign(secret, b"m")
    assert signing.verify(public, b"m", b"") is False
    assert signing.verify(public, b"m", signature[:-1]) is False
    assert signing.verify(secret, b"m", signature) is False              # the secret key in place of the public
    short = tmp_path / "short.pub"
    short.write_bytes(b"not a key")
    assert signing.verify(short, b"m", signature) is False
    with pytest.raises(signing.SignatureError, match="cannot read"):
        signing.verify(tmp_path / "absent.pub", b"m", signature)


def test_keygen_does_not_replace_a_file(keys, tmp_path):
    public, secret = keys
    before = secret.read_bytes()
    with pytest.raises(signing.SignatureError, match="exists"):
        signing.keygen(secret, tmp_path / "other.pub")
    assert secret.read_bytes() == before and not (tmp_path / "other.pub").exists()


def test_keygen_sign_verify_through_the_commands(real_signer, tmp_path, capsys):
    secret, public, pack = tmp_path / "k.sec", tmp_path / "k.pub", tmp_path / "p.yaml"
    pack.write_text(PACK)
    assert cli.main(["keygen", "--secret-out", str(secret), "--public-out", str(public)]) == 0
    err = capsys.readouterr().err
    assert "1952 bytes" in err and "32 bytes" in err and "ML-DSA-65" in err
    assert real_signer["module_build"] in err                    # the command says which module made the key
    assert cli.main(["sign", str(pack), "--secret", str(secret)]) == 0
    assert (tmp_path / "p.yaml.sig").stat().st_size == 3309       # the raw signature, as before
    assert cli.main(["verify", str(pack), "--key", str(public)]) == 0
    pack.write_text(PACK + "# changed\n")
    assert cli.main(["verify", str(pack), "--key", str(public)]) == 1


def test_an_old_secret_key_gets_the_reason(real_signer, tmp_path, capsys):
    """A secret key of an earlier version has 4032 bytes (the expanded key). The seed cannot be
    computed from it."""
    old, pack = tmp_path / "old.sec", tmp_path / "p.yaml"
    old.write_bytes(bytes(4032))
    pack.write_text("id: x\n")
    assert cli.main(["sign", str(pack), "--secret", str(old)]) == 2
    err = capsys.readouterr().err
    assert "this secret key was made by an earlier version: run `asc keygen` again" in err
    assert len(err.strip().splitlines()) == 1 and not (tmp_path / "p.yaml.sig").exists()


@pytest.mark.parametrize("size", [0, 31, 33, 1952])
def test_a_key_of_another_size(size, real_signer, tmp_path, capsys):
    bad, pack = tmp_path / "bad.sec", tmp_path / "p.yaml"
    bad.write_bytes(bytes(size))
    pack.write_text("id: x\n")
    assert cli.main(["sign", str(pack), "--secret", str(bad)]) == 2
    err = capsys.readouterr().err
    assert "not an ML-DSA-65 key" in err and len(err.strip().splitlines()) == 1


def test_the_tool_never_reads_the_secret_key(keys, monkeypatch):
    public, secret = keys
    real_open = os.open
    opened = []

    def watch(path, *args, **kwargs):
        opened.append(os.fspath(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", watch)
    real_read = Path.read_bytes
    monkeypatch.setattr(Path, "read_bytes", lambda self: opened.append(str(self)) or real_read(self))
    signing.sign(secret, b"m")
    assert str(secret) not in opened


# --- no program, and a program that fails ---------------------------------------------------------------------
def _tree(tmp_path) -> Path:
    tree = tmp_path / "tree"
    tree.mkdir(exist_ok=True)
    (tree / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    return tree


COMMANDS = {
    "keygen": lambda t: ["keygen", "--secret-out", str(t / "n.sec"), "--public-out", str(t / "n.pub")],
    "sign": lambda t: ["sign", str(t / "p.yaml"), "--secret", str(t / "k.sec")],
    "verify": lambda t: ["verify", str(t / "p.yaml"), "--key", str(t / "k.pub")],
    "attest": lambda t: ["attest", str(_tree(t)), "--secret", str(t / "k.sec"), "-o", str(t / "att.json")],
    "pq-scan --require-signature": lambda t: ["pq-scan", str(_tree(t)), "--pack", str(t / "p.yaml"),
                                              "--require-signature", "--key", str(t / "k.pub")],
    "migrate --require-signature": lambda t: ["migrate", str(_tree(t)), "--pack", str(t / "p.yaml"), "-o",
                                              str(t / "plan"), "--require-signature", "--key", str(t / "k.pub")],
    "dashboard --secret": lambda t: ["dashboard", str(_tree(t)), "--build", str(t / "site"),
                                     "--secret", str(t / "k.sec")],
}


def _inputs(tmp_path) -> None:
    (tmp_path / "k.sec").write_bytes(bytes(32))
    (tmp_path / "k.pub").write_bytes(bytes(1952))
    (tmp_path / "p.yaml").write_text(PACK)
    (tmp_path / "p.yaml.sig").write_bytes(bytes(3309))


@pytest.mark.parametrize("command", sorted(COMMANDS))
def test_each_command_refuses_with_one_line_when_no_signer(command, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(signing, "_located", lambda: None)
    _inputs(tmp_path)
    assert cli.main(COMMANDS[command](tmp_path)) == 2
    err = capsys.readouterr().err
    lines = [ln for ln in err.strip().splitlines() if "no signer program" in ln]
    assert len(lines) == 1 and "Traceback" not in err, err
    for made in ("n.sec", "n.pub", "att.json", "att.json.sig", "site", "plan"):
        assert not (tmp_path / made).exists(), made


def test_a_scan_works_with_no_signer(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(signing, "_located", lambda: None)
    assert cli.main(["pq-scan", str(_tree(tmp_path)), "--format", "json"]) in (0, 1)
    assert "no signer program" not in capsys.readouterr().err


def test_signing_works_with_the_tool_inside_the_scanned_tree(real_signer, tmp_path, monkeypatch, capsys):
    """The usual layout: the project has its own virtual environment, and the signer program is in
    it. `asc attest .` scans the directory that holds the program, and it signs."""
    project = _tree(tmp_path)
    program, digest = signing._located()
    inside = project / ".venv" / "lib" / "site-packages" / "asclepius" / "_bin"
    inside.mkdir(parents=True)
    (inside / "asclepius-signer").write_bytes(program.read_bytes())
    (inside / "asclepius-signer").chmod(0o755)
    _located(monkeypatch, inside / "asclepius-signer", digest)
    signing.keygen(tmp_path / "k.sec", tmp_path / "k.pub")
    monkeypatch.chdir(project)
    assert cli.main(["attest", ".", "--secret", str(tmp_path / "k.sec"), "--public", str(tmp_path / "k.pub"),
                     "-o", str(tmp_path / "att.json")]) == 0, capsys.readouterr().err
    assert cli.main(["verify", str(tmp_path / "att.json"), "--key", str(tmp_path / "k.pub")]) == 0


@pytest.mark.parametrize("name", ["asclepius-signer", "_bin/asclepius-signer", "asclepius-signer-linux-amd64"])
def test_a_planted_program_in_the_scanned_tree_is_never_run(name, real_signer, tmp_path, monkeypatch, capsys):
    """The scanned tree is untrusted. A file there with the name of the signer does not run: the tool
    asks its two places, and the digest of the package decides."""
    project = _tree(tmp_path)
    log = tmp_path / "planted.log"
    fake_signer.make((project / name).parent, name=Path(name).name, record=str(log))
    signing.keygen(tmp_path / "k.sec", tmp_path / "k.pub")
    monkeypatch.chdir(project)
    monkeypatch.setenv("PATH", f"{project}{os.pathsep}{os.environ['PATH']}")
    assert cli.main(["attest", ".", "--secret", str(tmp_path / "k.sec"), "-o", str(tmp_path / "att.json")]) == 0
    assert not log.exists()


def _answer(**changes) -> str:
    return json.dumps({**fake_signer.INFO, "signature": base64.b64encode(bytes(3309)).decode(), **changes})


def test_sign_names_the_build_that_it_expects(tmp_path, monkeypatch):
    log = _fake(tmp_path, monkeypatch)
    (tmp_path / "k.sec").write_bytes(bytes(32))
    with pytest.raises(signing.SignatureError):           # the stand-in answers `info` to each command
        signing.sign(tmp_path / "k.sec", b"the message")
    info_run, sign_run = _runs(log)
    assert info_run["args"] == ["info"]
    assert sign_run["args"] == ["sign", "--secret", str(tmp_path / "k.sec"), "--expect-build", "v1.26.0-cd900eea"]
    assert bytes.fromhex(sign_run["stdin"]) == b"the message"


BAD_ANSWERS = {
    "another build in the answer": _answer(module_build="v1.26.0"),
    "a development answer to a release program": _answer(certificate=None, release=False),
    "another platform in the answer": _answer(platform="plan9/386"),      # never the platform of the host
    "no signature": json.dumps(fake_signer.INFO),
    "a short signature": _answer(signature=base64.b64encode(bytes(3308)).decode()),
    "a signature that is not base64": _answer(signature="@@@"),
    "a signature that is not text": _answer(signature=7),
    "an extra key": _answer(extra=1),
    "not json": "signed",
    "a list": "[1]",
    "empty": "",
}


@pytest.mark.parametrize("case", sorted(BAD_ANSWERS))
def test_sign_answer_must_name_the_expected_build(case, tmp_path, monkeypatch):
    """One call binds the statement to the program that signs it: the answer of `sign` carries the
    info of the program, and it must equal the info that the tool checked."""
    monkeypatch.delenv("ASCLEPIUS_DEV_SIGNER", raising=False)
    wrapper = tmp_path / "bin" / "asclepius-signer"
    wrapper.parent.mkdir()
    info = json.dumps(fake_signer.INFO)
    (tmp_path / "bin" / "answer").write_text(BAD_ANSWERS[case])
    wrapper.write_text(f"#!/bin/sh\nif [ \"$1\" = info ]; then cat <<'EOF'\n{info}\nEOF\nelse cat "
                       f"\"{tmp_path / 'bin' / 'answer'}\"; fi\n")
    wrapper.chmod(0o755)
    import hashlib

    _located(monkeypatch, wrapper, hashlib.sha256(wrapper.read_bytes()).hexdigest())
    (tmp_path / "k.sec").write_bytes(bytes(32))
    with pytest.raises(signing.SignatureError, match="answer of the signer"):
        signing.sign(tmp_path / "k.sec", b"m")


def test_a_refusal_of_the_program_is_one_clean_line(tmp_path, monkeypatch):
    wrapper = tmp_path / "bin" / "asclepius-signer"
    wrapper.parent.mkdir()
    info = json.dumps(fake_signer.INFO)
    wrapper.write_text(f"#!/bin/sh\nif [ \"$1\" = info ]; then cat <<'EOF'\n{info}\nEOF\nelse "
                       "printf 'asclepius-signer: sign: the \\033[31mreason\\nmore' >&2; exit 2; fi\n")
    wrapper.chmod(0o755)
    import hashlib

    monkeypatch.delenv("ASCLEPIUS_DEV_SIGNER", raising=False)
    _located(monkeypatch, wrapper, hashlib.sha256(wrapper.read_bytes()).hexdigest())
    (tmp_path / "k.sec").write_bytes(bytes(32))
    (tmp_path / "k.pub").write_bytes(bytes(1952))
    for run in (lambda: signing.sign(tmp_path / "k.sec", b"m"),
                lambda: signing.verify(tmp_path / "k.pub", b"m", bytes(3309)),
                lambda: signing.keygen(tmp_path / "n.sec", tmp_path / "n.pub")):
        with pytest.raises(signing.SignatureError) as e:
            run()
        assert "the" in str(e.value) and "reason" in str(e.value)
        assert "\x1b" not in str(e.value) and "\n" not in str(e.value)


def test_attest_writes_no_file_when_the_signer_fails(tmp_path, monkeypatch, capsys):
    """All or nothing: a signer that fails, or that does not answer in time, leaves no evidence file."""
    from asclepius import _signerexec

    out = tmp_path / "out"
    out.mkdir()
    (tmp_path / "k.sec").write_bytes(bytes(32))
    _fake(tmp_path, monkeypatch)                               # answers `info` to `sign`: not a signature
    args = ["attest", str(_tree(tmp_path)), "--secret", str(tmp_path / "k.sec"), "-o", str(out / "att.json")]
    assert cli.main(args) == 2
    assert list(out.iterdir()) == [] and "Traceback" not in capsys.readouterr().err
    _fake(tmp_path / "slow", monkeypatch, sleep=30)
    monkeypatch.setattr(_signerexec, "TIMEOUT_SECONDS", 0.3)
    assert cli.main(args) == 2
    assert list(out.iterdir()) == [] and "did not answer" in capsys.readouterr().err


def test_module_block_is_what_the_program_said():
    block = signing.module_block(fake_signer.INFO)
    assert block == {"name": "Go Cryptographic Module", "version": "v1.26.0", "build": "v1.26.0-cd900eea",
                     "certificate": "CMVP #5581", "fips140_enabled": True, "release": True,
                     "program": "asclepius-signer 0.2.0", "platform": signing.host_platform()}
    dev = signing.module_block({**fake_signer.INFO, **fake_signer.DEV})
    assert dev["certificate"] is None and dev["release"] is False and dev["build"] == "v1.26.0-cd900eea"


def test_sign_of_a_file_that_is_absent_is_exit_2(tmp_path, capsys):
    (tmp_path / "k.sec").write_bytes(bytes(32))
    assert cli.main(["sign", str(tmp_path / "absent.yaml"), "--secret", str(tmp_path / "k.sec")]) == 2
    err = capsys.readouterr().err
    assert err.startswith("error: ") and "absent.yaml" in err and "Traceback" not in err


def test_a_system_with_no_posix_calls_gets_the_plain_line(tmp_path, monkeypatch, capsys):
    """Windows has no signer program and no `fcntl` module. A signing command there gives the line
    "no signer program", not an import error: the check for a program comes before each POSIX call."""
    import sys

    monkeypatch.setattr(signing, "_located", lambda: None)
    monkeypatch.setitem(sys.modules, "fcntl", None)                  # `import fcntl` raises ImportError
    monkeypatch.delitem(sys.modules, "asclepius._signerexec", raising=False)
    monkeypatch.delattr(os, "geteuid")
    monkeypatch.delattr(os, "memfd_create", raising=False)
    assert signing.available() is False
    assert cli.main(["keygen", "--secret-out", str(tmp_path / "s"), "--public-out", str(tmp_path / "p")]) == 2
    err = capsys.readouterr().err
    assert "no signer program" in err and "Traceback" not in err and "fcntl" not in err
