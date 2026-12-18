"""A post-quantum key or certificate is a quantum-safe finding: migration progress.

Before this rule an ML-DSA or ML-KEM key, certificate or request gave no finding at all, so the
inventory, the CBOM and the dashboard share never counted the keys that a team had already migrated.
A quantum-safe finding never blocks readiness and never fails a gate.
"""
import datetime

import pytest

from asclepius import cli, engine, packs

pytest.importorskip("cryptography")
mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
mlkem = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mlkem")

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))


def _spki(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _cert(key) -> bytes:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pq")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
            .sign(key, None))
    return cert.public_bytes(serialization.Encoding.PEM)


@pytest.mark.parametrize(("cls", "label"), [
    ("MLDSA44", "ML-DSA-44"), ("MLDSA65", "ML-DSA-65"), ("MLDSA87", "ML-DSA-87"),
    ("MLKEM768", "ML-KEM-768"), ("MLKEM1024", "ML-KEM-1024"),
])
def test_a_post_quantum_public_key_file_is_safe(tmp_path, cls, label):
    mod = mldsa if cls.startswith("MLDSA") else mlkem
    (tmp_path / "pq.pub.pem").write_bytes(_spki(getattr(mod, f"{cls}PrivateKey").generate().public_key()))
    [f] = engine.scan_certificates([str(tmp_path)])
    assert f.category == "quantum-safe"
    assert label in f.detail and "post-quantum" in f.detail


def test_a_post_quantum_certificate_is_safe_and_counted(tmp_path, capsys):
    import json

    (tmp_path / "pq.crt").write_bytes(_cert(mldsa.MLDSA65PrivateKey.generate()))
    assert cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable", "--format", "json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    [f] = doc["findings"]
    assert f["category"] == "quantum-safe" and "ML-DSA-65" in f["detail"]
    assert "migration deadline" not in f["detail"]      # the expiry note is about classical keys


def test_a_post_quantum_certificate_in_source_is_safe(tmp_path):
    (tmp_path / "trust.py").write_text(f'ANCHOR = """{_cert(mldsa.MLDSA87PrivateKey.generate()).decode()}"""\n')
    found = [f for f in cli._pq_findings(PACK, str(tmp_path)) if "embedded in a text file" in f.detail]
    assert [f.category for f in found] == ["quantum-safe"] and "ML-DSA-87" in found[0].detail


def test_the_cbom_names_the_parameter_set(tmp_path, capsys):
    import json

    (tmp_path / "pq.crt").write_bytes(_cert(mldsa.MLDSA65PrivateKey.generate()))
    assert cli.main(["pq-scan", str(tmp_path), "--format", "cbom"]) == 0
    names = {c["name"] for c in json.loads(capsys.readouterr().out)["components"]}
    assert "ML-DSA-65" in names


def test_without_the_post_quantum_classes_a_key_of_unknown_type_stays_low(tmp_path, monkeypatch):
    monkeypatch.setattr(engine, "_post_quantum_key_types", lambda: ())
    (tmp_path / "pq.pub.pem").write_bytes(_spki(mldsa.MLDSA65PrivateKey.generate().public_key()))
    [f] = engine.scan_certificates([str(tmp_path)])
    assert f.category == "quantum-vulnerable" and f.confidence == "low"
