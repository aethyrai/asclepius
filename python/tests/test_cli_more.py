"""CLI paths that were uncovered: keygen/sign/verify error handling, and the estate-discovery helpers
behind `asc tui`."""

from __future__ import annotations

from pathlib import Path

import pytest

from asclepius import cli, packs, signing

PACK = b"id: test-pack\nname: Test\ncrypto_indicators:\n  - {id: rsa, name: RSA, patterns: ['rsa']}\n"


# ---------------------------------------------------------------------------
# keygen / sign / verify
# ---------------------------------------------------------------------------
needs_mldsa = pytest.mark.skipif(not signing._backend_available(), reason="dilithium-py not installed")


@needs_mldsa
def test_keygen_sign_verify_roundtrip_and_failures(tmp_path, capsys):
    sec, pub = tmp_path / "k.sec", tmp_path / "k.pub"
    assert cli.main(["keygen", "--secret-out", str(sec), "--public-out", str(pub)]) == 0
    pack = tmp_path / "p.yaml"
    pack.write_bytes(PACK)
    assert cli.main(["sign", str(pack), "--secret", str(sec)]) == 0
    assert cli.main(["verify", str(pack), "--key", str(pub)]) == 0
    assert "OK" in capsys.readouterr().out
    # explicit --sig, tampered pack, missing sig, missing secret
    sig = tmp_path / "p.yaml.sig"
    assert cli.main(["verify", str(pack), "--key", str(pub), "--sig", str(sig)]) == 0
    pack.write_bytes(PACK + b"# tampered\n")
    assert cli.main(["verify", str(pack), "--key", str(pub)]) == 1
    sig.unlink()
    assert cli.main(["verify", str(pack), "--key", str(pub)]) == 1
    assert cli.main(["sign", str(pack), "--secret", str(tmp_path / "missing.sec")]) == 2
    assert cli.main(["verify", "no-such-pack-id", "--key", str(pub)]) == 2


def test_signing_commands_fail_closed_without_backend(monkeypatch, tmp_path, capsys):
    def boom(*a, **k):
        raise signing.SignatureError("no backend")

    monkeypatch.setattr(signing, "keygen", boom)
    monkeypatch.setattr(signing, "sign", boom)
    monkeypatch.setattr(signing, "verify", boom)
    assert cli.main(["keygen", "--secret-out", str(tmp_path / "s"), "--public-out", str(tmp_path / "p")]) == 2
    pack = tmp_path / "p.yaml"
    pack.write_bytes(PACK)
    (tmp_path / "k.sec").write_bytes(b"x")
    assert cli.main(["sign", str(pack), "--secret", str(tmp_path / "k.sec")]) == 2
    (tmp_path / "p.yaml.sig").write_bytes(b"x")
    (tmp_path / "k.pub").write_bytes(b"x")
    assert cli.main(["verify", str(pack), "--key", str(tmp_path / "k.pub")]) == 2
    assert "no backend" in capsys.readouterr().err


def test_verify_without_any_trust_key(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("ASCLEPIUS_TRUST_KEY", raising=False)
    monkeypatch.setattr(cli, "_resolve_trust_key", lambda k: None)
    pack = tmp_path / "p.yaml"
    pack.write_bytes(PACK)
    assert cli.main(["verify", str(pack)]) == 2
    assert "no trust key" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# validate accepts pack ids; estate discovery; tui without a TTY
# ---------------------------------------------------------------------------
def test_validate_accepts_bundled_id_and_rejects_unknown(capsys):
    assert cli.main(["validate", "pq-readiness"]) == 0
    assert cli.main(["validate", "no-such-pack"]) == 2
    assert "error" in capsys.readouterr().err


def test_estate_discovery(tmp_path):
    for name, marker in (("alpha", ".git"), ("beta", "package.json"), (".hidden", ".git")):
        d = tmp_path / name
        d.mkdir()
        (d / marker).mkdir() if marker == ".git" else (d / marker).write_text("{}")
    (tmp_path / "notarepo").mkdir()
    assert [Path(p).name for p in cli._discover_repos(str(tmp_path))] == ["alpha", "beta"]
    assert cli._is_estate_target(str(tmp_path))
    assert not cli._is_estate_target(str(tmp_path / "alpha"))
    assert cli._discover_repos(str(tmp_path / "missing")) == []
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    (tmp_path / "alpha" / "a.py").write_text("k = rsa.generate_private_key(3, 2048)\n")
    progress = []
    res = cli._scan_estate(pack, str(tmp_path), progress=lambda i, n, name: progress.append((i, n, name)))
    assert [r[0] for r in res] == ["alpha", "beta"]
    assert any(f["category"] == "quantum-vulnerable" for f in res[0][2]) and res[1][2] == []
    assert progress[0] == (0, 2, "alpha") and progress[-1] == (2, 2, "")


def test_tui_refuses_without_tty(capsys):
    assert cli.main(["tui", "."]) == 2
    assert "TTY" in capsys.readouterr().err
