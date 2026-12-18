"""Certificate/key scanning (needs the [certs] extra → cryptography)."""

import pytest

pytest.importorskip("cryptography")

from asclepius import engine  # noqa: E402


def _write_rsa_key(path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))


def test_scan_certificates_flags_rsa_key(tmp_path):
    _write_rsa_key(tmp_path / "server.key")
    findings = engine.scan_certificates([str(tmp_path)])
    assert any("RSA-2048" in f.detail for f in findings)
    assert all(f.severity == "high" for f in findings)


def test_scan_certificates_ignores_non_cert_files(tmp_path):
    (tmp_path / "notes.txt").write_text("this mentions rsa but isn't a cert file")
    assert engine.scan_certificates([str(tmp_path)]) == []


def test_scan_certificates_skips_oversize(tmp_path, monkeypatch):
    monkeypatch.setattr(engine, "_MAX_CERT_BYTES", 16)
    _write_rsa_key(tmp_path / "big.key")  # PKCS8 RSA-2048 PEM is well over 16 bytes
    assert engine.scan_certificates([str(tmp_path)]) == []


def test_small_rsa_key_is_vulnerable_and_undersized(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # undersized
    (tmp_path / "weak.key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    findings = engine.scan_certificates([str(tmp_path)])
    # Shor-breakable at any size; undersized makes it worse, never the Grover category
    assert findings and findings[0].category == "quantum-vulnerable" and "undersized" in findings[0].detail
