"""Post-quantum (ML-DSA-65) pack signing/verification."""

import pytest

from asclepius import cli, signing

pytestmark = pytest.mark.usefixtures("real_signer")   # the signing commands need the signer program


# a rule pack that a scan can use
PACK = 'id: t\nname: T\ncrypto_indicators:\n  - {id: rsa, name: RSA, patterns: ["rsa"]}\n'
CRLF_PACK = PACK.replace("\n", "\r\n").encode()


def test_algorithm_is_ml_dsa_65():
    assert signing.ALGORITHM == "ML-DSA-65"


def test_cli_keygen_sign_verify(tmp_path):
    sec, pub = tmp_path / "k.sec", tmp_path / "k.pub"
    assert cli.main(["keygen", "--secret-out", str(sec), "--public-out", str(pub)]) == 0
    assert sec.is_file() and pub.is_file()

    pack = tmp_path / "p.yaml"
    pack.write_text(PACK)
    assert cli.main(["sign", str(pack), "--secret", str(sec)]) == 0
    assert (tmp_path / "p.yaml.sig").is_file()

    assert cli.main(["verify", str(pack), "--key", str(pub)]) == 0
    pack.write_text(PACK + "# changed\n")          # change after signing
    assert cli.main(["verify", str(pack), "--key", str(pub)]) == 1


def test_verify_accepts_signed_crlf_pack(tmp_path):
    # CWE-347: a validly-signed pack with CRLF line endings must verify (it is signed and verified
    # over the EXACT bytes, never text re-encoded, which would collapse CRLF).
    sec, pub = tmp_path / "k.sec", tmp_path / "k.pub"
    cli.main(["keygen", "--secret-out", str(sec), "--public-out", str(pub)])
    pack = tmp_path / "crlf.yaml"
    pack.write_bytes(CRLF_PACK)     # CRLF
    assert cli.main(["sign", str(pack), "--secret", str(sec)]) == 0
    assert cli.main(["verify", str(pack), "--key", str(pub)]) == 0
    assert pack.read_bytes() == CRLF_PACK  # signing never rewrites the pack


def test_attest_produces_signed_verifiable_attestation(tmp_path):
    import json

    sec, pub = tmp_path / "k.sec", tmp_path / "k.pub"
    cli.main(["keygen", "--secret-out", str(sec), "--public-out", str(pub)])
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("rsa.generate_private_key()\n")
    att = tmp_path / "att.json"

    assert cli.main(["attest", str(src), "--secret", str(sec), "--public", str(pub),
                     "-o", str(att), "--framework", "nist-800-171"]) == 0
    assert att.is_file() and (tmp_path / "att.json.sig").is_file()
    data = json.loads(att.read_text())
    assert data["type"] == "pq-readiness-attestation"
    assert data["schema_version"] == "3"
    assert data["quantum_ready"] is False        # RSA was found
    assert data["framework"] == "nist-800-171"
    assert data["controls"]                       # mapped to real requirements
    assert data["pack"]["id"] == "pq-readiness"
    assert "readiness_criterion" in data
    assert "node_modules" in data["coverage"]["excluded_dirs"]   # scope disclosed, not overstated
    assert data["coverage"]["max_depth"] >= 1
    assert "archives_unexamined" in data["coverage"]             # archive coverage disclosed
    assert data["subject"]["digest_truncated"] is False
    assert data["subject"]["content_digest"].startswith("sha256:")  # bound to tree state
    assert data["subject"]["files_scanned"] >= 1
    assert data["signer"]["key_id"].startswith("sha256:")           # non-repudiation hint

    # the attestation verifies, and any tamper breaks the signature
    assert cli.main(["verify", str(att), "--key", str(pub)]) == 0
    att.write_text(att.read_text().replace('"framework": "nist-800-171"', '"framework": "forged"'))
    assert cli.main(["verify", str(att), "--key", str(pub)]) == 1
