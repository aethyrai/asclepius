"""An undersized classical key, and key material that the scan cannot open, are quantum-vulnerable.

Shor's algorithm breaks RSA, DSA, DH and EC keys of every size. An undersized key is broken
classically as well: that makes it worse, never better. Before this rule an RSA-1024 key was
`quantum-weakened` (the Grover category), so `--fail-on-vulnerable` passed and `asc attest` signed
`quantum_ready: true` for it. SECURITY.md names that a vulnerability.

A keystore that the scan cannot open (JKS, BKS, an encrypted PKCS#12, an opaque PKCS#7) gets the
rule of an unparsed PEM private key: treat it as classical. The finding has low confidence.
"""
import json

import pytest

from asclepius import cli, engine

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, rsa  # noqa: E402


def _write_key(path, key):
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))


@pytest.mark.parametrize("pubkey, label", [
    (lambda: rsa.generate_private_key(65537, 1024).public_key(), "RSA-1024"),
    (lambda: dsa.generate_private_key(1024).public_key(), "DSA-1024"),
    (lambda: ec.generate_private_key(ec.SECP192R1()).public_key(), "EC-secp192r1"),
    (lambda: dh.generate_parameters(2, 512).generate_private_key().public_key(), "DH-512"),
])
def test_an_undersized_classical_key_is_vulnerable(pubkey, label):
    assert engine._classify_public_key(pubkey()) == (label, "undersized")


def test_an_undersized_key_finding_is_vulnerable_and_says_it_is_undersized(tmp_path):
    _write_key(tmp_path / "old.key", rsa.generate_private_key(65537, 1024))
    [finding] = engine.scan_certificates([str(tmp_path)])
    assert finding.category == "quantum-vulnerable"
    assert "RSA-1024" in finding.detail
    assert "undersized" in finding.detail and "Shor-breakable" in finding.detail


def test_a_full_size_key_detail_does_not_say_undersized(tmp_path):
    _write_key(tmp_path / "ok.key", rsa.generate_private_key(65537, 2048))
    [finding] = engine.scan_certificates([str(tmp_path)])
    assert finding.category == "quantum-vulnerable"
    assert "undersized" not in finding.detail


def test_the_gate_fails_on_an_undersized_key(tmp_path):
    _write_key(tmp_path / "old.key", rsa.generate_private_key(65537, 1024))
    assert cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable"]) == 1


@pytest.mark.parametrize("name, data, words", [
    ("app.jks", b"\xfe\xed\xfe\xed" + b"\0" * 32, "Java keystore"),
    ("app.bks", b"\0" * 36, "Java keystore"),
    ("locked.p12", b"0\x82 not a readable pkcs12", "PKCS#12"),
    ("chain.p7b", b"not a readable pkcs7", "PKCS#7"),
])
def test_key_material_that_cannot_be_opened_is_vulnerable_with_low_confidence(tmp_path, name, data, words):
    (tmp_path / name).write_bytes(data)
    [finding] = engine.scan_certificates([str(tmp_path)])
    assert finding.category == "quantum-vulnerable"
    assert finding.confidence == "low"
    assert words in finding.detail


@pytest.mark.usefixtures("real_signer")
def test_an_attestation_is_not_ready_for_an_undersized_key(tmp_path):
    tree = tmp_path / "tree"
    tree.mkdir()
    _write_key(tree / "old.key", rsa.generate_private_key(65537, 1024))
    sec, pub = tmp_path / "k.sec", tmp_path / "k.pub"
    assert cli.main(["keygen", "--secret-out", str(sec), "--public-out", str(pub)]) == 0
    att = tmp_path / "attestation.json"
    assert cli.main(["attest", str(tree), "--secret", str(sec), "-o", str(att)]) == 0
    doc = json.loads(att.read_text())
    assert doc["quantum_ready"] is False
    assert doc["summary"]["quantum_vulnerable"] == 1
    assert doc["summary"]["quantum_weakened"] == 0
