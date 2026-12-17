"""More detection rules: cloud KMS, PKCS#11, VPN/IPsec, PGP, S/MIME.

Each rule has positive fixtures (a high-confidence finding is required) and negative fixtures (no
high-confidence finding is permitted): precision is part of the rule.
"""
import base64
import shutil
from pathlib import Path

import pytest

from asclepius import cli, engine, packs

FIX = Path(__file__).parent / "fixtures" / "detect"
PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
RULES = ["cloud-kms", "pkcs11", "vpn-ipsec", "pgp", "smime"]
RULE_NAMES = {r.id: r.name for r in PACK.crypto_rules}


def _scan_file(src: Path, tmp_path: Path):
    """Scan ONE fixture file in a clean directory (the fixtures live under `tests/`)."""
    work = tmp_path / src.parent.parent.name / src.parent.name / src.name.replace(".", "_")
    work.mkdir(parents=True)
    shutil.copy(src, work / src.name)
    return cli._pq_findings(PACK, str(work))


def test_the_pack_has_the_five_rules():
    for rule in RULES:
        r = next(x for x in PACK.crypto_rules if x.id == rule)
        assert r.status == "vulnerable" and r.advice and r.patterns


@pytest.mark.parametrize("rule", RULES)
def test_positive_fixtures_are_found(rule, tmp_path):
    files = sorted((FIX / rule / "positive").iterdir())
    assert files
    for f in files:
        hits = [x for x in _scan_file(f, tmp_path) if x.confidence == "high" and RULE_NAMES[rule] in x.detail]
        assert hits, f.name


@pytest.mark.parametrize("rule", RULES)
def test_negative_fixtures_give_no_high_confidence_finding(rule, tmp_path):
    files = sorted((FIX / rule / "negative").iterdir())
    assert files
    for f in files:
        bad = [x for x in _scan_file(f, tmp_path) if x.confidence == "high" and x.category == "quantum-vulnerable"]
        assert not bad, (f.name, [x.detail for x in bad])


@pytest.mark.parametrize(("rule", "line"), [
    ("cloud-kms", 'KeySpec="RSA_2048"'), ("cloud-kms", "CustomerMasterKeySpec: RSA_3072"),
    ("cloud-kms", 'key_spec = "ECC_NIST_P384"'), ("cloud-kms", '"KeySpec": "ECC_NIST_P521"'),
    ("cloud-kms", 'algorithm = "RSA_DECRYPT_OAEP_3072_SHA256"'), ("cloud-kms", 'key_type = "EC-HSM"'),
    ("cloud-kms", 'algorithm: EC_SIGN_P384_SHA384'), ("cloud-kms", 'key_type = "RSA"'),
    ("pkcs11", "m = CKM_ECDH1_DERIVE"), ("pkcs11", "t = CKK_EC"),
    ("smime", "openssl cms -sign -in a"),
])
def test_each_listed_token_matches(rule, line, tmp_path):
    (tmp_path / "x.tf").write_text(line + "\n")
    assert any(RULE_NAMES[rule] in f.detail for f in engine.scan_crypto(PACK, [str(tmp_path)]))


# --- PGP: decode the key block, do not guess from a regex -----------------------------------------
def _armor(body: bytes, kind: str = "PUBLIC KEY BLOCK") -> str:
    b64 = base64.b64encode(body).decode()
    return f"-----BEGIN PGP {kind}-----\nComment: test\n\n{b64}\n=AAAA\n-----END PGP {kind}-----\n"


def _v4_key_packet(algo: int, rest: bytes = b"") -> bytes:
    body = bytes([4]) + b"\x00\x00\x00\x01" + bytes([algo]) + rest
    return bytes([0xC0 | 6, len(body)]) + body          # new-format header, tag 6 (public key)


@pytest.mark.parametrize(("algo", "name"), [
    (1, "RSA"), (2, "RSA"), (3, "RSA"), (16, "ElGamal"), (17, "DSA"), (18, "ECDH"), (19, "ECDSA"),
    (22, "EdDSA"), (25, "X25519"), (27, "Ed25519"),
])
def test_pgp_key_block_names_the_algorithm(tmp_path, algo, name):
    (tmp_path / "key.asc").write_text(_armor(_v4_key_packet(algo)))
    found = engine.scan_certificates([str(tmp_path)])
    assert [(f.category, f.confidence) for f in found] == [("quantum-vulnerable", "high")]
    assert f"PGP public key {name}" in found[0].detail


def test_pgp_rsa_key_block_names_rsa_and_its_size(tmp_path):
    (tmp_path / "key.asc").write_text(_armor(_v4_key_packet(1, b"\x0c\x00" + b"\xff" * 4)))     # MPI of 3072 bits
    found = engine.scan_certificates([str(tmp_path)])
    assert "PGP public key RSA-3072" in found[0].detail


def test_pgp_old_format_and_binary_and_v3_packets(tmp_path):
    v3 = bytes([3]) + b"\x00\x00\x00\x01" + b"\x00\x00" + bytes([17])
    (tmp_path / "old.gpg").write_bytes(bytes([0x80 | (6 << 2) | 0, len(v3)]) + v3)           # old format, 1-byte length
    v4 = bytes([4]) + b"\x00\x00\x00\x01" + bytes([19])
    (tmp_path / "two.pgp").write_bytes(bytes([0x80 | (6 << 2) | 1]) + len(v4).to_bytes(2, "big") + v4)
    (tmp_path / "sec.asc").write_text(_armor(bytes([0xC0 | 5, len(v4)]) + v4, "PRIVATE KEY BLOCK"))
    details = sorted(f.detail.split(" — ")[0] for f in engine.scan_certificates([str(tmp_path)]))
    assert details == ["PGP public key DSA", "PGP public key ECDSA", "PGP secret key ECDSA"]


@pytest.mark.parametrize("text", [
    "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n!!!not base64!!!\n-----END PGP PUBLIC KEY BLOCK-----\n",
    _armor(b""), _armor(b"\x00\x01\x02"), _armor(bytes([0xC0 | 2, 3, 1, 2, 3])),       # a signature packet first
    _armor(_v4_key_packet(99)), _armor(bytes([0xC0 | 6, 0xFF, 0, 0, 0, 3, 4, 0, 0])),  # unknown id; long length
    _armor(bytes([0xC0 | 6, 2, 9, 9])),                                                 # unknown key version
    _armor(bytes([0x80 | (6 << 2) | 3, 4, 0, 0])),                                      # indeterminate length
])
def test_pgp_unreadable_block_is_low_confidence(tmp_path, text):
    (tmp_path / "key.asc").write_text(text)
    found = engine.scan_certificates([str(tmp_path)])
    assert len(found) == 1 and found[0].confidence == "low"
    assert "PGP key material" in found[0].detail


def test_a_non_pgp_asc_file_gives_no_finding(tmp_path):
    (tmp_path / "notes.asc").write_text("just some text\n")
    (tmp_path / "empty.gpg").write_bytes(b"")
    assert engine.scan_certificates([str(tmp_path)]) == []


def test_a_parsed_pgp_key_file_is_reported_once(tmp_path):
    (tmp_path / "key.asc").write_text(_armor(_v4_key_packet(1)))
    found = cli._pq_findings(PACK, str(tmp_path))
    assert len(found) == 1 and "PGP public key RSA" in found[0].detail


# --- PKCS#7 ---------------------------------------------------------------------------------------
def _p7(tmp_path, name, encoding_name):
    crypto = pytest.importorskip("cryptography")
    assert crypto
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import pkcs7
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    enc = getattr(serialization.Encoding, encoding_name)
    (tmp_path / name).write_bytes(pkcs7.serialize_certificates([cert], enc))


@pytest.mark.parametrize(("name", "enc"), [("mail.p7s", "DER"), ("chain.p7b", "PEM"), ("x.p7c", "DER"),
                                           ("m.p7m", "PEM")])
def test_p7_with_an_rsa_certificate_is_reported(tmp_path, name, enc):
    _p7(tmp_path, name, enc)
    found = engine.scan_certificates([str(tmp_path)])
    assert len(found) == 1 and found[0].category == "quantum-vulnerable"
    assert "PKCS#7 certificate RSA-2048" in found[0].detail and found[0].confidence == "high"


def test_corrupt_p7s_is_opaque_not_a_crash(tmp_path):
    (tmp_path / "bad.p7s").write_bytes(b"\x30\x82not a pkcs7 structure")
    found = engine.scan_certificates([str(tmp_path)])
    assert [(f.category, f.confidence) for f in found] == [("quantum-vulnerable", "low")]
    assert "PKCS#7" in found[0].detail and "opaque" in found[0].detail


def test_p7_without_the_certs_extra_is_opaque(tmp_path, monkeypatch):
    (tmp_path / "mail.p7s").write_bytes(b"\x30\x82\x00\x00")
    import builtins

    real = builtins.__import__

    def no_crypto(name, *a, **k):
        if name == "cryptography" or name.startswith("cryptography."):
            raise ImportError(name)
        return real(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", no_crypto)
    found = engine.scan_certificates([str(tmp_path)])
    assert found[0].confidence == "low" and "PKCS#7" in found[0].detail


def test_the_new_file_types_have_cert_relevance():
    for name in ("a.asc", "a.gpg", "a.pgp", "a.p7s", "a.p7m", "a.p7b", "a.p7c"):
        assert engine.finding_relevance(f"/r/{name}") == "cert", name


# --- a private key INSIDE a JSON or YAML value --------------------------------------
def _rsa_pem(kind="PKCS8"):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    fmt = getattr(serialization.PrivateFormat, kind)
    return key.private_bytes(serialization.Encoding.PEM, fmt, serialization.NoEncryption()).decode()


def test_a_google_service_account_key_file_is_found(tmp_path, capsys):
    import json

    (tmp_path / "service-account.json").write_text(json.dumps({
        "type": "service_account", "project_id": "p", "private_key_id": "abc",
        "private_key": _rsa_pem(), "client_email": "x@p.iam.gserviceaccount.com"}, indent=2))
    found = cli._pq_findings(PACK, str(tmp_path))
    assert [(f.category, f.confidence) for f in found] == [("quantum-vulnerable", "high")]
    assert "private key RSA-2048" in found[0].detail and "embedded in a text file" in found[0].detail
    assert found[0].location.endswith("service-account.json:5")
    assert cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable"]) == 1


def test_a_traditional_pem_key_in_a_json_string_is_high_confidence_and_reported_once(tmp_path):
    import json

    (tmp_path / "cfg.json").write_text(json.dumps({"key": _rsa_pem("TraditionalOpenSSL")}))
    found = cli._pq_findings(PACK, str(tmp_path))
    assert len(found) == 1 and found[0].confidence == "high" and "private key RSA-2048" in found[0].detail


def test_a_kubernetes_secret_with_a_base64_tls_key_is_found(tmp_path):
    b64 = base64.b64encode(_rsa_pem().encode()).decode()
    (tmp_path / "secret.yaml").write_text(
        f"apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\ndata:\n  tls.crt: AAAA\n  tls.key: {b64}\n")
    found = cli._pq_findings(PACK, str(tmp_path))
    assert len(found) == 1 and "private key RSA-2048" in found[0].detail
    assert found[0].location.endswith("secret.yaml:6")


def test_a_pem_key_in_a_yaml_block_is_parsed(tmp_path):
    pem = "\n".join("    " + ln for ln in _rsa_pem().splitlines())
    (tmp_path / "values.yaml").write_text(f"tls:\n  key: |\n{pem}\n")
    found = cli._pq_findings(PACK, str(tmp_path))
    assert len(found) == 1 and "private key RSA-2048" in found[0].detail and found[0].confidence == "high"


def test_a_jwk_serialised_as_a_json_string_is_found(tmp_path):
    import json

    jwk = json.dumps({"kty": "RSA", "n": "abc", "e": "AQAB", "d": "secret"})
    (tmp_path / "cfg.json").write_text(json.dumps({"signing_jwk": jwk}))
    assert any("JSON Web Key" in f.detail for f in cli._pq_findings(PACK, str(tmp_path)))


@pytest.mark.parametrize("text", [
    '{"private_key": "-----BEGIN PRIVATE KEY-----\\nnot base64 at all\\n-----END PRIVATE KEY-----\\n"}',
    '{"private_key": "-----BEGIN PRIVATE KEY-----\\nMIIE"}',                    # no END marker
    'data:\n  tls.key: !!!notbase64!!!\n', 'data:\n  tls.key: aGVsbG8gd29ybGQ=\n',   # decodes, not a key
])
def test_an_embedded_key_block_that_does_not_parse_is_still_a_finding_or_nothing(tmp_path, text):
    name = "x.yaml" if text.startswith("data") else "x.json"
    (tmp_path / name).write_text(text)
    found = engine.scan_embedded_keys([str(tmp_path)])
    assert all(f.confidence == "high" and "not parsed" in f.detail for f in found)     # certain key material
    assert len(found) == (1 if "END PRIVATE KEY" in text else 0)


def test_embedded_key_scan_limits(tmp_path, monkeypatch):
    import json

    pem = _rsa_pem()
    (tmp_path / "many.json").write_text(json.dumps({f"k{i}": pem for i in range(5)}))
    monkeypatch.setattr(engine, "_MAX_EMBEDDED_KEYS_PER_FILE", 2)
    assert len(engine.scan_embedded_keys([str(tmp_path)])) == 2
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "k.json").write_text(json.dumps({"k": pem}))
    (tmp_path / "server.key").write_text(pem)                   # a key FILE: the certificate scan's job
    assert {f.location.rsplit("/", 1)[1].split(":")[0] for f in engine.scan_embedded_keys([str(tmp_path)])} \
        == {"many.json"}
    assert engine.scan_embedded_keys([str(tmp_path / "nope")]) == []
    monkeypatch.setattr(engine, "_read_text_capped", lambda _p: None)
    assert engine.scan_embedded_keys([str(tmp_path)]) == []


# --- remaining branches of the PGP and embedded-key readers ---------------------------------------
def test_pgp_two_octet_length_packet(tmp_path):
    body = bytes([4]) + b"\x00\x00\x00\x01" + bytes([17]) + b"\x00" * 300
    n = len(body) - 192
    (tmp_path / "k.gpg").write_bytes(bytes([0xC0 | 6, 192 + (n >> 8), n & 0xFF]) + body)
    assert "PGP public key DSA" in engine.scan_certificates([str(tmp_path)])[0].detail


@pytest.mark.parametrize("raw", [
    bytes([0xC0 | 6, 230, 1, 2, 3]),                 # partial body length
    bytes([0x80 | (6 << 2) | 2, 0, 0]),              # old format, 4-byte length cut short
    bytes([0xC0 | 2, 3, 1, 2, 3]),                   # a signature packet, not a key
])
def test_binary_pgp_data_that_is_not_a_readable_key_packet(tmp_path, raw):
    (tmp_path / "x.gpg").write_bytes(raw)
    found = engine.scan_certificates([str(tmp_path)])
    assert found == [] or found[0].confidence == "low"


def test_pgp_key_packet_with_an_empty_body_and_armor_without_a_blank_line(tmp_path):
    (tmp_path / "a.asc").write_text(_armor(bytes([0xC0 | 6, 0])))
    b64 = base64.b64encode(_v4_key_packet(19)).decode()
    head, tail = "-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----"
    (tmp_path / "b.asc").write_text(f"{head}\n{b64}{tail}\n")       # no blank line, no line break
    found = {f.location.rsplit("/", 1)[1]: f for f in engine.scan_certificates([str(tmp_path)])}
    assert found["a.asc"].confidence == "low" and "PGP" in found["b.asc"].detail


def test_an_encrypted_embedded_key_is_certain_key_material(tmp_path):
    (tmp_path / "x.json").write_text(
        '{"k": "-----BEGIN ENCRYPTED PRIVATE KEY-----\\nMIIE\\n-----END ENCRYPTED PRIVATE KEY-----\\n"}')
    found = engine.scan_embedded_keys([str(tmp_path)])
    assert [(f.category, f.confidence) for f in found] == [("quantum-vulnerable", "high")]
    assert "PEM block found, not parsed" in found[0].detail


def test_embedded_keys_without_the_certs_extra_and_with_bad_base64(tmp_path, monkeypatch):
    (tmp_path / "x.json").write_text(
        '{"k": "-----BEGIN RSA PRIVATE KEY-----\\nMIIE\\n-----END RSA PRIVATE KEY-----\\n"}')
    (tmp_path / "s.yaml").write_text("data:\n  tls.key: QUJDREVGR0hJSktMTU5PUFFS=A\n")     # wrong padding
    import builtins

    real = builtins.__import__

    def no_crypto(name, *a, **k):
        if name == "cryptography" or name.startswith("cryptography."):
            raise ImportError(name)
        return real(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", no_crypto)
    found = engine.scan_embedded_keys([str(tmp_path)])
    assert len(found) == 1 and "RSA key/cert material" in found[0].detail and found[0].confidence == "high"


def test_native_and_python_paths_agree_on_the_detect_fixtures(tmp_path, monkeypatch):
    work = tmp_path / "detect"
    shutil.copytree(FIX, work)

    def keys():
        return sorted((f.category, f.detail, f.location, f.confidence) for f in cli._pq_findings(PACK, str(work)))

    default = keys()
    monkeypatch.setenv("ASCLEPIUS_NO_NATIVE", "1")
    assert keys() == default and len(default) > 20
