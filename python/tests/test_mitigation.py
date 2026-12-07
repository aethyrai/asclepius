"""Mitigation knowledge layer — usage-disambiguated PQ targets, language/library mapping.

The headline guarantee: key-exchange migrates to ML-KEM and signatures to ML-DSA (not the lumped
"ML-KEM / ML-DSA"), and the advice text that cites those targets is never mistaken for already-PQ.
"""

from asclepius import mitigation as M


def _usages(name: str) -> dict:
    m = M.mitigation_for(name)
    return {u.kind: u for u in m.usages} if m else {}


def test_curve25519_splits_signature_and_key_exchange():
    u = _usages("Curve25519 family")
    assert set(u) == {"signature", "key-exchange"}
    assert u["signature"].pq_target == "ML-DSA-65" and u["signature"].strong_target == "ML-DSA-87"
    assert u["key-exchange"].pq_target == "ML-KEM-768" and u["key-exchange"].hybrid == "X25519MLKEM768"


def test_generic_ecc_rule_name_is_both_not_ecdsa_only():
    # the ECC rule NAME mentions ECDSA/ECDH; it must classify as ECC-both, not shadowed to ECDSA-only
    m = M.mitigation_for("Elliptic-curve crypto (ECDSA/ECDH/EC — Shor-breakable) — use ML-KEM / ML-DSA")
    assert m is not None and m.family == "ECC"
    assert {u.kind for u in m.usages} == {"signature", "key-exchange"}


def test_advice_citing_target_is_not_read_as_already_pq():
    # full detail includes "use ML-KEM ... ML-DSA" advice — must NOT be treated as already-migrated
    assert M.mitigation_for("RSA (Shor-breakable) — use ML-KEM for key exchange, ML-DSA for signatures")


def test_single_usage_families_target_the_right_primitive():
    assert _usages("ECDSA")["signature"].pq_target == "ML-DSA-65"
    assert _usages("ECDH")["key-exchange"].pq_target == "ML-KEM-768"
    assert _usages("Diffie-Hellman key exchange")["key-exchange"].pq_target == "ML-KEM-768"
    assert _usages("DSA signatures")["signature"].pq_target == "ML-DSA-65"


def test_rsa_is_dual_use():
    u = _usages("RSA")
    assert "signature" in u and "encryption" in u


def test_already_pq_returns_none():
    for s in ("ML-KEM-768", "ML-DSA-65", "SLH-DSA / SPHINCS+",
              "Hybrid post-quantum key exchange (classical + ML-KEM) X25519MLKEM768"):
        assert M.mitigation_for(s) is None


def test_weakened_families_get_classical_upgrades_not_pq():
    h = M.mitigation_for("Legacy hash MD5/SHA-1 (broken classically)")
    assert h.usages[0].kind == "hash" and "SHA" in h.usages[0].pq_target
    s = M.mitigation_for("Weak/legacy symmetric ciphers (DES/3DES/RC4)")
    assert "AES-256" in s.usages[0].pq_target


def test_language_inference():
    assert M.language_of("a/b/x.py:3") == "python"
    assert M.language_of("src/main.rs:9") == "rust"
    assert M.language_of("p/x.go:1") == "go"
    assert M.language_of("web/app.tsx:1") == "node"
    assert M.language_of("Main.java:2") == "java"
    assert M.language_of("k.pem:0") == ""        # not source -> no language


def test_rust_library_is_the_public_crates_with_generic_fallback():
    assert "ml-dsa" in M.library_for("rust").name
    assert M.library_for("python").name.startswith("oqs")
    assert M.library_for("cobol") is M.GENERIC_LIB   # unknown language -> generic liboqs


def test_snippets_present_and_use_recommended_libraries():
    for lang in ("python", "rust", "node", "go", "java"):
        assert M.snippet_for(lang, "signature") and M.snippet_for(lang, "key-exchange")
    assert "ml_dsa" in M.snippet_for("rust", "signature")[1]   # AFTER uses the public crate
    assert "oqs" in M.snippet_for("python", "key-exchange")[1]
    assert M.snippet_for("cobol", "signature") is None             # no template -> None
