"""Defects from the precision review of 2026-12-08 (230 worklist findings on 35 repositories).

1. A rule bounded by `\\b` misses a constant name: `_` is a word character, so `\\becdsa\\b` does not
   match `PKCS_ECDSA_P256_SHA256` (rcgen, ring).
2. A PEM public key or a certificate request is never read: the embedded-key search takes private
   keys and certificates only, and the analyzer has no loader for the two.
3. A rule names a source that it cannot know: Vault PKI `key_type = "ec"` and a JWK `kty: 'EC'` in
   TypeScript were reported as "Cloud KMS".
4. The migration plan listed low-confidence findings: 88 of 88 in source code were not live crypto.
"""
import pytest

from asclepius import cli, migrate, packs
from asclepius.engine import Finding

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
NAME = {r.id: r.name for r in PACK.crypto_rules}


def _rules_on(tmp_path, name: str, text: str) -> dict[str, str]:
    """{rule id: confidence} of the quantum-vulnerable findings of one file."""
    (tmp_path / name).write_text(text)
    out: dict[str, str] = {}
    for f in cli._pq_findings(PACK, str(tmp_path)):
        if f.category != "quantum-vulnerable":
            continue
        for rid, rname in NAME.items():
            if f.detail.startswith(rname):
                out[rid] = f.confidence
    return out


# --- 1: constant names with underscores ----------------------------------------------------------
@pytest.mark.parametrize(("line", "rule"), [
    ("let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;", "ecc"),
    ("let alg = &signature::ECDSA_P256_SHA256_ASN1_SIGNING;", "ecc"),
    ("let k = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng)?;", "ecc"),
    ("params.alg = &rcgen::PKCS_RSA_SHA256;", "rsa"),
    ("let v = &signature::RSA_PKCS1_2048_8192_SHA256;", "rsa"),
    ("let s = &signature::RSA_PSS_SHA512;", "rsa"),
])
def test_a_constant_name_with_underscores_is_found(tmp_path, line, rule):
    found = _rules_on(tmp_path, "keys.rs", line + "\n")
    assert found.get(rule) == "high", found


@pytest.mark.parametrize("line", [
    "let codecdsa_count = 3;",               # the name inside a longer word is not the algorithm
    "let x = PKCS_RSAX_FLAG;",
])
def test_a_longer_word_is_not_the_algorithm(tmp_path, line):
    found = _rules_on(tmp_path, "x.rs", line + "\n")
    assert "ecc" not in found and "rsa" not in found, found


# --- 2: public keys and certificate requests ------------------------------------------------------
def _ed25519_public_pem() -> str:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    return ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def test_a_public_key_pinned_in_source_is_found(tmp_path):
    pem = _ed25519_public_pem()
    (tmp_path / "verify.ts").write_text(f"const PUBLIC_KEY_PEM = `{pem}`\n")
    found = [f for f in cli._pq_findings(PACK, str(tmp_path)) if "embedded in a text file" in f.detail]
    assert len(found) == 1, [f.detail for f in cli._pq_findings(PACK, str(tmp_path))]
    assert found[0].category == "quantum-vulnerable" and found[0].confidence == "high"
    assert "Ed25519" in found[0].detail and found[0].location.endswith("verify.ts:1")


def test_a_pkcs1_rsa_public_key_is_read(tmp_path):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.PKCS1).decode()
    (tmp_path / "pins.py").write_text(f'PIN = """{pem}"""\n')
    found = [f for f in cli._pq_findings(PACK, str(tmp_path)) if "embedded in a text file" in f.detail]
    assert len(found) == 1 and "RSA" in found[0].detail and "2048" in found[0].detail, found


def test_a_post_quantum_public_key_in_source_is_not_a_finding(tmp_path):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

    pem = mldsa.MLDSA65PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    (tmp_path / "pin.ts").write_text(f"const PQ_KEY = `{pem}`\n")
    assert not [f for f in cli._pq_findings(PACK, str(tmp_path))
                if "embedded in a text file" in f.detail and f.category == "quantum-vulnerable"]


@pytest.mark.parametrize("kind", ["certificate", "certificate request"])
def test_a_post_quantum_certificate_or_request_in_source_is_not_a_finding(tmp_path, kind):
    """Before the fix an embedded ML-DSA certificate was 'certificate material (unparsed)'."""
    import datetime

    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import NameOID
    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

    key = mldsa.MLDSA65PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pq")])
    if kind == "certificate":
        now = datetime.datetime.now(datetime.timezone.utc)
        obj = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
               .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
               .sign(key, None))
    else:
        obj = x509.CertificateSigningRequestBuilder().subject_name(name).sign(key, None)
    pem = obj.public_bytes(serialization.Encoding.PEM).decode()
    (tmp_path / "trust.py").write_text(f'ANCHOR = """{pem}"""\n')
    assert not [f for f in cli._pq_findings(PACK, str(tmp_path))
                if "embedded in a text file" in f.detail and f.category == "quantum-vulnerable"]


def test_a_damaged_request_block_in_source_is_unparsed_material(tmp_path):
    pytest.importorskip("cryptography")
    block = "-----BEGIN NEW CERTIFICATE REQUEST-----\nnot base64 at all\n-----END NEW CERTIFICATE REQUEST-----"
    (tmp_path / "old.py").write_text(f'CSR = """{block}"""\n')
    found = [f for f in cli._pq_findings(PACK, str(tmp_path)) if "embedded in a text file" in f.detail]
    assert len(found) == 1 and found[0].confidence == "low" and "unparsed" in found[0].detail, found


def test_a_certificate_request_file_names_its_key(tmp_path):
    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "client")]))
           .sign(key, hashes.SHA256()))
    (tmp_path / "client.csr").write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    found = [f for f in cli._pq_findings(PACK, str(tmp_path)) if "client.csr" in f.location]
    assert len(found) == 1, found
    assert found[0].confidence == "high" and "RSA" in found[0].detail and "3072" in found[0].detail


# --- 3: a rule does not name a source that it cannot know -----------------------------------------
@pytest.mark.parametrize(("name", "line", "want", "not_want"), [
    ("pki.tf", '  key_type = "ec"', "ecc", "cloud-kms"),
    ("pki.tf", '  key_type = "rsa"', "rsa", "cloud-kms"),
    ("pki.hcl", 'key_type="ec"', "ecc", "cloud-kms"),
    ("kv.tf", '  key_type = "EC-HSM"', "cloud-kms", "ecc"),
    ("kv.tf", '  key_type = "RSA"', "cloud-kms", "rsa"),
    ("attest.ts", "  key: { kty: 'EC', crv: 'P-256', x, y },", "jwk-js", "cloud-kms"),
    ("jwk.js", "const k = { kty: 'OKP', crv: 'Ed25519', x }", "jwk-js", "cloud-kms"),
    ("vault.bicep", "    kty: 'RSA'", "azure-key-vault-bicep", "jwk-js"),
])
def test_a_key_type_is_named_by_the_rule_of_its_file(tmp_path, name, line, want, not_want):
    found = _rules_on(tmp_path, name, line + "\n")
    assert want in found and not_want not in found, found


# --- 4: the migration plan lists high-confidence findings only ------------------------------------
def test_a_low_confidence_finding_is_a_mention_not_a_plan_item():
    live = Finding("src", "quantum-vulnerable", "RSA (Shor-breakable)", location="src/a.py:9")
    comment = Finding("src", "quantum-vulnerable", "RSA (Shor-breakable)", location="src/b.py:3",
                      confidence="low")
    fams, _ = migrate._group([live, comment])
    assert [loc for loc, _ in fams[0]["locations"]] == ["src/a.py:9"]
    data = migrate.plan_data(".", "0.2.0", [live, comment])
    assert data["counts"] == {"actionable": 1, "families": 1, "mentions": 1}
