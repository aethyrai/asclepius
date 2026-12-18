"""CBOM algorithm properties: the quantum security level, the primitive and the parameter set.

Before this change a weakened asset (MD5, SHA-1, DES, RC4) had `nistQuantumSecurityLevel: 1`. NIST
level 1 is the strength of AES-128, so the CBOM rated a broken hash at the level of a sound cipher.
A post-quantum asset had no level, although its parameter set states it (FIPS 203 and FIPS 204).
"""
import json

import pytest

from asclepius import cli, ownreports, report
from asclepius.engine import Finding


def _cbom(findings):
    return {c["name"]: c for c in json.loads(report.format_cbom(findings))["components"]}


def _f(category, detail, role=""):
    return Finding("codebase", category, detail, location="/r/a.py:1", role=role)


def _props(comp):
    return comp["cryptoProperties"].get("algorithmProperties", {})


@pytest.mark.parametrize(("detail", "level"), [
    ("Legacy hash MD5/SHA-1 (broken classically; Grover compounds) — use SHA-256", 0),
    ("Weak/legacy symmetric ciphers (DES/3DES/RC4; AES-128 is Grover-weakened) — use AES-256-GCM", 0),
    ("TLS: RC4-SHA in ssl_ciphers", 0),
    ("TLS: TLS_AES_128_GCM_SHA256 in ssl_ciphers", 1),
    ("SSH: aes128-ctr in Ciphers", 1),
])
def test_a_weakened_asset_level(detail, level):
    [comp] = _cbom([_f("quantum-weakened", detail)]).values()
    assert _props(comp)["nistQuantumSecurityLevel"] == level


@pytest.mark.parametrize(("detail", "level", "param"), [
    ("ML-KEM / Kyber (post-quantum KEM, FIPS 203) — ok", None, None),
    ("TLS: X25519MLKEM768 in ssl_ecdh_curve", 3, "768"),
    ("TLS: SecP384r1MLKEM1024 in ssl_ecdh_curve", 5, "1024"),
    ("X.509 certificate ML-DSA-65 — post-quantum (FIPS 204); migration-ready", 3, "65"),
    ("X.509 certificate ML-DSA-87 — post-quantum (FIPS 204); migration-ready", 5, "87"),
    ("public key ML-DSA-44 — post-quantum (FIPS 204); migration-ready", 2, "44"),
    ("public key ML-KEM-768 — post-quantum (FIPS 203); migration-ready", 3, "768"),
    ("SSH: mlkem768x25519-sha256 in KexAlgorithms", 3, "768"),
])
def test_a_post_quantum_asset_level_comes_from_its_parameter_set(detail, level, param):
    [comp] = _cbom([_f("quantum-safe", detail)]).values()
    props = _props(comp)
    assert props.get("nistQuantumSecurityLevel") == level
    assert props.get("parameterSetIdentifier") == param


@pytest.mark.parametrize(("category", "detail", "role", "primitive"), [
    ("quantum-vulnerable", "RSA signatures (Shor-breakable) — use ML-DSA", "signature", "signature"),
    ("quantum-vulnerable", "X25519 / X448 key agreement (Curve25519, Shor-breakable) — x", "key-establishment",
     "key-agree"),
    ("quantum-vulnerable", "TLS: ECDHE-RSA-AES256-GCM-SHA384 in ssl_ciphers", "", "key-agree"),
    ("quantum-vulnerable", "SSH: ssh-ed25519 in HostKeyAlgorithms", "", "signature"),
    ("quantum-vulnerable", "RSA (Shor-breakable) — use ML-KEM for key exchange, ML-DSA for signatures", "", None),
    ("quantum-weakened", "Legacy hash MD5/SHA-1 (broken classically; Grover compounds) — x", "", "hash"),
    ("quantum-weakened", "TLS: RC4-SHA in ssl_ciphers", "", "stream-cipher"),
    ("quantum-weakened", "Weak/legacy symmetric ciphers (DES/3DES/RC4; AES-128 is Grover-weakened) — x", "",
     None),
    ("quantum-weakened", "SSH: aes128-ctr in Ciphers", "", "block-cipher"),
    ("quantum-safe", "X.509 certificate ML-DSA-65 — post-quantum (FIPS 204); migration-ready", "", "signature"),
    ("quantum-safe", "TLS: X25519MLKEM768 in ssl_ecdh_curve", "", "kem"),
    ("quantum-safe", "LMS / HSS / XMSS (post-quantum stateful hash-based signatures, SP 800-208) — x", "",
     "signature"),
])
def test_the_primitive(category, detail, role, primitive):
    [comp] = _cbom([_f(category, detail, role)]).values()
    assert _props(comp).get("primitive") == primitive


def test_a_real_cbom_with_the_new_properties_passes_the_exact_schema(tmp_path, capsys):
    (tmp_path / "a.java").write_text('Signature.getInstance("SHA256withRSA");\nMessageDigest.getInstance("MD5");\n')
    (tmp_path / "nginx.conf").write_text("ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n")
    assert cli.main(["pq-scan", str(tmp_path), "--format", "cbom"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert ownreports.is_own_report(doc)
    props = {c["name"]: _props(c) for c in doc["components"]}
    assert props["X25519MLKEM768 (TLS setting)"] == {"nistQuantumSecurityLevel": 3, "primitive": "kem",
                                                     "parameterSetIdentifier": "768"}
