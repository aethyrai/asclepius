"""The signed attestation seals the CBOM and covers the same scope as `asc pq-scan`."""
import hashlib
import json

import pytest

from asclepius import cli, packs, signing

pytestmark = pytest.mark.usefixtures("real_signer")   # the signing commands need the signer program


def _tree(tmp_path):
    """One Shor-breakable source line plus a declared crypto dependency."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "k.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n"
                              "key = rsa.generate_private_key(65537, 2048)\n")
    (src / "requirements.txt").write_text("paramiko==3.4.0\n")
    return src


def _keys(tmp_path):
    sec, pub = tmp_path / "k.sec", tmp_path / "k.pub"
    assert cli.main(["keygen", "--secret-out", str(sec), "--public-out", str(pub)]) == 0
    return sec, pub


def _attest(tmp_path, src, *extra):
    """keygen + attest; returns (att_path, pub_path)."""
    sec, pub = _keys(tmp_path)
    out = tmp_path / "ev"
    out.mkdir()
    att = out / "attestation.json"
    assert cli.main(["attest", str(src), "--secret", str(sec), "-o", str(att), *extra]) == 0
    return att, pub


def test_attest_writes_cbom_and_records_its_hash(tmp_path):
    att, pub = _attest(tmp_path, _tree(tmp_path))
    doc = json.loads(att.read_text())
    cbom = att.with_name("attestation.cbom.json")
    assert doc["schema_version"] == "3"
    assert doc["cbom"] == {"file": "attestation.cbom.json",
                           "sha256": "sha256:" + hashlib.sha256(cbom.read_bytes()).hexdigest()}
    assert json.loads(cbom.read_text())["bomFormat"] == "CycloneDX"
    assert cli.main(["verify", str(att), "--key", str(pub), "--cbom", str(cbom)]) == 0


def test_tampered_cbom_fails_verification(tmp_path, capsys):
    att, pub = _attest(tmp_path, _tree(tmp_path))
    cbom = att.with_name("attestation.cbom.json")
    assert "RSA" in cbom.read_text()
    cbom.write_text(cbom.read_text().replace("RSA", "AES"))
    assert cli.main(["verify", str(att), "--key", str(pub), "--cbom", str(cbom)]) == 1
    assert "CBOM does not match" in capsys.readouterr().err


def test_missing_cbom_file_exits_2(tmp_path, capsys):
    att, pub = _attest(tmp_path, _tree(tmp_path))
    assert cli.main(["verify", str(att), "--key", str(pub), "--cbom", str(tmp_path / "nope.json")]) == 2
    assert "cannot read --cbom" in capsys.readouterr().err


def test_cbom_is_not_checked_when_the_signature_is_invalid(tmp_path, capsys):
    att, pub = _attest(tmp_path, _tree(tmp_path))
    cbom = att.with_name("attestation.cbom.json")
    att.write_text(att.read_text().replace('"quantum_ready": false', '"quantum_ready": true'))
    assert cli.main(["verify", str(att), "--key", str(pub), "--cbom", str(cbom)]) == 1
    err = capsys.readouterr().err
    assert "INVALID signature" in err and "CBOM" not in err


def _hand_signed(tmp_path, doc, name):
    sec, pub = _keys(tmp_path)
    f = tmp_path / name
    f.write_text(doc)
    (tmp_path / (name + ".sig")).write_bytes(signing.sign(sec, f.read_bytes())[0])
    return f, pub


def test_a_statement_of_an_earlier_format_is_not_accepted(tmp_path, capsys):
    """A statement of format "1" or "2" names no signing module. Its signature holds, and `asc verify`
    does not accept it: exit 1, with the reason. With --cbom, the missing CBOM record comes first."""
    old, pub = _hand_signed(tmp_path, json.dumps(
        {"schema_version": "1", "type": "pq-readiness-attestation", "findings": []}), "old.json")
    assert cli.main(["verify", str(old), "--key", str(pub)]) == 1
    captured = capsys.readouterr()
    assert "signature: valid" in captured.out and 'the format "1" and names no signing module' in captured.err
    assert cli.main(["verify", str(old), "--key", str(pub), "--cbom", str(old)]) == 1
    assert "records no CBOM" in capsys.readouterr().err


@pytest.mark.parametrize("body", ["id: t\nname: t\n", "[1, 2]", '{"type": "other"}'])
def test_cbom_flag_on_a_non_attestation_exits_2(tmp_path, capsys, body):
    f, pub = _hand_signed(tmp_path, body, "p.yaml")
    assert cli.main(["verify", str(f), "--key", str(pub), "--cbom", str(f)]) == 2
    assert "not a PQ-readiness attestation" in capsys.readouterr().err


def test_attestation_scope_equals_pq_scan_scope(tmp_path, capsys):
    src = _tree(tmp_path)
    att, _ = _attest(tmp_path, src)
    doc = json.loads(att.read_text())
    capsys.readouterr()
    assert cli.main(["pq-scan", str(src), "--format", "json"]) == 0
    scan = json.loads(capsys.readouterr().out)

    def keys(fs):
        return {(f["category"], f["detail"], f["location"]) for f in fs}

    assert keys(doc["findings"]) == keys(scan["findings"])
    assert {f["category"] for f in doc["findings"]} >= {"quantum-vulnerable", "quantum-dependency"}
    assert doc["coverage"]["scans"] == [
        "source patterns", "certificates/keys", "SSH/TLS settings", "declared dependencies"]


def test_a_dependency_finding_does_not_block_readiness(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "requirements.txt").write_text("paramiko==3.4.0\n")
    att, _ = _attest(tmp_path, src)
    doc = json.loads(att.read_text())
    assert [f["category"] for f in doc["findings"]] == ["quantum-dependency"]
    assert doc["quantum_ready"] is True


def test_coverage_lists_each_excluded_class(tmp_path):
    att, _ = _attest(tmp_path, _tree(tmp_path))
    assert json.loads(att.read_text())["coverage"]["excluded_classes"] == [
        "archive contents", "compiled binaries", "excluded directories",
        "paths deeper than max_depth", "unreadable paths", "dynamic or FFI crypto use"]


def test_attestation_records_the_rule_file_hash(tmp_path):
    att, _ = _attest(tmp_path, _tree(tmp_path))
    doc = json.loads(att.read_text())
    assert doc["pack"]["sha256"] == "sha256:" + packs.pack_sha256(packs.resolve_pack("pq-readiness"))


@pytest.mark.parametrize("args", [
    ["-o", "missing-dir/att.json"],
    ["-o", "att.json", "--cbom-output", "att.json"],
    ["-o", "att.json", "--cbom-output", "att.json.sig"],
    ["-o", "att.json", "--cbom-output", "missing-dir/c.json"],
])
def test_bad_output_paths_exit_2_and_write_nothing(tmp_path, monkeypatch, args):
    src = _tree(tmp_path)
    sec, _ = _keys(tmp_path)
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    assert cli.main(["attest", str(src), "--secret", str(sec), *args]) == 2
    assert list(work.iterdir()) == []


def test_output_without_json_suffix(tmp_path, monkeypatch):
    src = _tree(tmp_path)
    sec, pub = _keys(tmp_path)
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    assert cli.main(["attest", str(src), "--secret", str(sec), "-o", "evidence"]) == 0
    assert sorted(p.name for p in work.iterdir()) == ["evidence", "evidence.cbom.json", "evidence.sig"]
    assert cli.main(["verify", "evidence", "--key", str(pub), "--cbom", "evidence.cbom.json"]) == 0


def test_cbom_output_overrides_the_path(tmp_path):
    custom = tmp_path / "inventory.json"
    att, pub = _attest(tmp_path, _tree(tmp_path), "--cbom-output", str(custom))
    assert json.loads(att.read_text())["cbom"]["file"] == "inventory.json"
    assert not att.with_name("attestation.cbom.json").exists()
    assert cli.main(["verify", str(att), "--key", str(pub), "--cbom", str(custom)]) == 0


def test_cbom_path_rule():
    assert cli._cbom_path("out/attestation.json").as_posix() == "out/attestation.cbom.json"
    assert cli._cbom_path("evidence").as_posix() == "evidence.cbom.json"


def test_pq_findings_matches_the_ast_scan_of_pq_scan(tmp_path, capsys):
    src = _tree(tmp_path)
    pack = cli._load("pq-readiness")
    assert cli.main(["pq-scan", str(src), "--ast", "--format", "json"]) == 0
    scan = json.loads(capsys.readouterr().out)["findings"]
    got = cli._pq_findings(pack, str(src), ast=True)
    assert {(f.category, f.detail, f.location) for f in got} == {
        (f["category"], f["detail"], f["location"]) for f in scan}
    assert all(f.pack_id == "pq-readiness" for f in got)
