"""The bundled pack ships unsigned; `--require-signature` gates a custom pack, fail-closed."""
import shutil

import pytest

from asclepius import cli, packs, signing

pytestmark = pytest.mark.usefixtures("real_signer")   # the signing commands need the signer program


def _signed_copy(tmp_path):
    """Copy pq-readiness.yaml, make a keypair, sign the copy. Returns (pack, pub)."""
    pack = tmp_path / "custom.yaml"
    shutil.copy(packs._data_dir() / "packs" / "pq-readiness.yaml", pack)
    pub = tmp_path / "k.pub"
    signing.keygen(tmp_path / "k.sec", pub)
    (tmp_path / "custom.yaml.sig").write_bytes(signing.sign(tmp_path / "k.sec", pack.read_bytes())[0])
    return pack, pub


def test_bundled_pack_has_no_signature_and_no_trust_key():
    d = packs._data_dir()
    assert not (d / "packs" / "pq-readiness.yaml.sig").exists()
    assert not (d / "trust").exists()


def test_require_signature_without_key_exits_2(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("ASCLEPIUS_TRUST_KEY", raising=False)
    assert cli.main(["pq-scan", str(tmp_path), "--require-signature"]) == 2
    assert "no trust key" in capsys.readouterr().err


@pytest.mark.parametrize("cmd", ["pq-scan", "migrate"])
def test_require_signature_accepts_a_valid_custom_pack(tmp_path, cmd):
    pack, pub = _signed_copy(tmp_path)
    src = tmp_path / "src"
    src.mkdir()
    extra = ["-o", str(tmp_path / "out")] if cmd == "migrate" else []
    assert cli.main([cmd, str(src), "--pack", str(pack), "--require-signature", "--key", str(pub)] + extra) == 0


def test_require_signature_rejects_a_changed_pack(tmp_path, capsys):
    pack, pub = _signed_copy(tmp_path)
    pack.write_text(pack.read_text() + "\n# changed\n")
    assert cli.main(["pq-scan", str(tmp_path), "--pack", str(pack), "--require-signature", "--key", str(pub)]) == 2
    assert "INVALID" in capsys.readouterr().err


def test_require_signature_rejects_an_unsigned_pack(tmp_path, capsys):
    pack, pub = _signed_copy(tmp_path)
    (tmp_path / "custom.yaml.sig").unlink()
    assert cli.main(["pq-scan", str(tmp_path), "--pack", str(pack), "--require-signature", "--key", str(pub)]) == 2
    assert "no signature" in capsys.readouterr().err


def test_require_signature_uses_the_env_key(tmp_path, monkeypatch):
    pack, pub = _signed_copy(tmp_path)
    src = tmp_path / "src"
    src.mkdir()
    monkeypatch.setenv("ASCLEPIUS_TRUST_KEY", str(pub))
    assert cli.main(["pq-scan", str(src), "--pack", str(pack), "--require-signature"]) == 0


@pytest.mark.parametrize("cmd", ["pq-scan", "attest", "migrate", "dashboard", "tui"])
def test_every_scan_command_has_the_flags(cmd):
    extra = ["--secret", "k"] if cmd == "attest" else []
    args = cli.build_parser().parse_args([cmd, ".", "--require-signature", "--key", "k.pub"] + extra)
    assert args.require_signature is True and args.key == "k.pub"


def test_without_the_flag_no_signature_is_checked(tmp_path):
    assert cli.main(["pq-scan", str(tmp_path)]) == 0


def test_verify_bundled_pack_without_key_exits_2(monkeypatch):
    monkeypatch.delenv("ASCLEPIUS_TRUST_KEY", raising=False)
    assert cli.main(["verify", "pq-readiness"]) == 2


def test_pack_sha256_changes_with_content(tmp_path):
    a = tmp_path / "a.yaml"
    a.write_text("id: a\nname: a\n")
    h1 = packs.pack_sha256(a)
    a.write_text("id: a\nname: b\n")
    assert len(h1) == 64 and h1 != packs.pack_sha256(a)


def test_load_pack_records_its_source_path():
    p = packs._data_dir() / "packs" / "pq-readiness.yaml"
    assert packs.load_pack(p).source_path == p
    assert packs.from_dict({"id": "x", "name": "x"}).source_path is None
