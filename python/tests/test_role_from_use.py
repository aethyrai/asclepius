"""The exposure role comes from the use that the scan saw, not from the algorithm family.

Before this rule `Signature.getInstance("SHA256withRSA")` and an Ed25519 `KeyPairGenerator` got the
key-establishment horizon (2030), because the RSA and Curve25519 rules mixed signatures and key
exchange. A signature has the signature horizon (2031) and the target ML-DSA, and key exchange has
2030 and ML-KEM. A rule states its role in the pack. A rule that mixes the two has no role, and the
worse case (key establishment) applies, as before.

C7: a certificate valid past the horizon is a long-lived key that stays trusted after the migration
deadline. "Harvest-now-decrypt-later" is the attack on recorded encrypted data, not on a certificate.
"""
import pytest

from asclepius import cli, engine, packs, risk

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
RULE = {r.id: r for r in PACK.crypto_rules}


def _findings(tmp_path, name, line, **kw):
    (tmp_path / name).write_text(line + "\n")
    return [f for f in cli._pq_findings(PACK, str(tmp_path), **kw) if f.category == "quantum-vulnerable"]


@pytest.mark.parametrize(("name", "line", "rule"), [
    ("Sign.java", 'Signature s = Signature.getInstance("SHA256withRSA");', "rsa-signature"),
    ("sign.js", "subtle.sign({name: 'RSA-PSS', saltLength: 32}, key, data)", "rsa-signature"),
    ("sig.py", "signer = pkcs1_15.new(key)", "rsa-signature"),
    ("Sign.java", 'Signature s = Signature.getInstance("SHA384withECDSA");', "ecdsa"),
    ("s.go", 'import "crypto/ecdsa"', "ecdsa"),
    ("s.cs", "using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);", "ecdsa"),
    ("s.swift", "let k = P256.Signing.PrivateKey()", "ecdsa"),
    ("K.java", 'KeyPairGenerator g = KeyPairGenerator.getInstance("Ed25519");', "eddsa"),
    ("s.py", "from nacl.signing import SigningKey", "eddsa"),
])
def test_a_signature_use_has_the_signature_role(tmp_path, name, line, rule):
    found = _findings(tmp_path, name, line)
    assert [f.detail for f in found if f.detail.startswith(RULE[rule].name)], [f.detail for f in found]
    for f in found:
        if f.detail.startswith(RULE[rule].name):
            assert risk.role_for(f) == risk.SIGNATURE


@pytest.mark.parametrize(("name", "line", "rule"), [
    ("K.java", 'KeyAgreement ka = KeyAgreement.getInstance("XDH");', "curve25519"),
    ("k.py", "from cryptography.hazmat.primitives.asymmetric import x25519", "curve25519"),
    ("e.cs", "using var dh = ECDiffieHellman.Create();", "ecc"),
    ("e.swift", "let k = P256.KeyAgreement.PrivateKey()", "ecc"),
    ("d.py", "params = dh.generate_parameters(generator=2, key_size=2048)", "diffie-hellman"),
])
def test_a_key_exchange_use_has_the_key_establishment_role(tmp_path, name, line, rule):
    found = [f for f in _findings(tmp_path, name, line) if f.detail.startswith(RULE[rule].name)]
    assert found and all(risk.role_for(f) == risk.KEY_ESTABLISHMENT for f in found)


def test_a_mixed_rsa_use_keeps_the_worse_case(tmp_path):
    [f] = _findings(tmp_path, "k.py", "key = rsa.generate_private_key(65537, 2048)")
    assert f.detail.startswith(RULE["rsa"].name) and risk.role_for(f) == risk.KEY_ESTABLISHMENT


def test_signature_and_key_exchange_now_score_differently(tmp_path):
    (tmp_path / "a.java").write_text('Signature.getInstance("SHA256withRSA");\n')
    (tmp_path / "b.java").write_text('KeyAgreement.getInstance("XDH");\n')
    scorer = risk.Scorer(risk.RiskConfig(), scan_year=2026)
    scores = {f.location.rsplit("/", 1)[1]: scorer.exposure(f).exposure_years
              for f in cli._pq_findings(PACK, str(tmp_path))}
    assert scores == {"a.java:1": 10, "b.java:1": 11}


@pytest.mark.parametrize(("rule", "role"), [
    ("rsa-signature", "signature"), ("ecdsa", "signature"), ("eddsa", "signature"),
    ("dsa", "signature"), ("jwt-alg", "signature"), ("ssh-pubkey", "signature"), ("ssh-privkey", "signature"),
    ("code-signing", "signature"), ("dnssec", "signature"),
    ("curve25519", "key-establishment"), ("diffie-hellman", "key-establishment"),
    ("tls-suite", "key-establishment"), ("vpn-ipsec", "key-establishment"),
    ("iac-tls-policy", "key-establishment"),
    ("rsa", ""), ("ecc", ""), ("cloud-kms", ""), ("pkcs11", ""),
])
def test_each_rule_states_its_role(rule, role):
    assert RULE[rule].role == role


def test_a_pack_role_must_be_known(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("id: x\nname: x\ncrypto_indicators:\n"
                   "  - {id: r, name: R, status: vulnerable, role: encryption, patterns: ['rsa']}\n")
    with pytest.raises(packs.PackError, match="role"):
        packs.load_pack(str(bad))


def test_the_role_is_not_a_finding_field_in_the_output(tmp_path, capsys):
    import json

    (tmp_path / "a.java").write_text('Signature.getInstance("SHA256withRSA");\n')
    assert cli.main(["pq-scan", str(tmp_path), "--format", "json"]) == 0
    [f] = json.loads(capsys.readouterr().out)["findings"]
    assert "role" not in f and f["exposure"]["role"] == "signature"


def test_the_native_and_python_paths_set_the_same_role(tmp_path):
    if engine._native_core is None:
        pytest.skip("native accelerator not installed")
    (tmp_path / "a.java").write_text('Signature.getInstance("SHA256withRSA");\n')
    native, _ = engine.scan_crypto_native(PACK, [str(tmp_path)])
    assert {f.role for f in native} == {"signature"}


# --- C7: certificate expiry wording ---------------------------------------------------------------
def test_a_long_lived_certificate_is_not_called_harvest_now_decrypt_later(tmp_path):
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "long")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now.replace(year=2036))
            .sign(key, hashes.SHA256()))
    from cryptography.hazmat.primitives.serialization import Encoding

    (tmp_path / "long.crt").write_bytes(cert.public_bytes(Encoding.PEM))
    [f] = engine.scan_certificates([str(tmp_path)])
    assert "harvest-now-decrypt-later" not in f.detail
    assert "valid past 2030: still trusted after the migration deadline" in f.detail


@pytest.mark.parametrize(("line", "rule"), [
    ("from Crypto.Signature import pkcs1_15\nsig = pkcs1_15.new(key).sign(h)\n", "rsa-signature"),
    ("from cryptography.hazmat.primitives.asymmetric import ec\nk.sign(d, ec.ECDSA(hashes.SHA256()))\n", "ecdsa"),
    ("from cryptography.hazmat.primitives.asymmetric import ed25519\nk = ed25519.Ed25519PrivateKey.generate()\n",
     "eddsa"),
])
def test_the_syntax_tree_scan_names_the_signature_rule(tmp_path, line, rule):
    (tmp_path / "s.py").write_text(line)
    found = engine.scan_crypto_ast(PACK, [str(tmp_path)])
    assert any(f.detail.startswith(RULE[rule].name) and f.role == "signature" for f in found), \
        [f.detail for f in found]


def test_the_syntax_tree_scan_names_x25519_key_agreement(tmp_path):
    (tmp_path / "k.py").write_text("from cryptography.hazmat.primitives.asymmetric import x25519\n"
                                   "k = x25519.X25519PrivateKey.generate()\n")
    found = engine.scan_crypto_ast(PACK, [str(tmp_path)])
    assert any(f.detail.startswith(RULE["curve25519"].name) and f.role == "key-establishment" for f in found)
