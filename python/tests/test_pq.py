"""Quantum-readiness scanning: find quantum-vulnerable crypto for PQ migration planning."""

import json

from asclepius import cli, engine, packs, report


def test_pq_readiness_pack_loads():
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    ids = {r.id for r in pack.crypto_rules}
    assert {"rsa", "ecc", "curve25519", "dsa"} <= ids


def test_scan_crypto_detects_shor_breakable(tmp_path):
    (tmp_path / "a.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
    )
    (tmp_path / "b.go").write_text('import "crypto/ecdsa"\n')
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    findings = engine.scan_crypto(pack, [str(tmp_path)])
    assert "quantum-vulnerable" in {f.category for f in findings}
    assert any("RSA" in f.detail for f in findings)
    assert any(":" in f.location for f in findings)  # file:line


def test_scan_crypto_skips_vendor_dirs(tmp_path):
    nm = tmp_path / "node_modules" / "x"
    nm.mkdir(parents=True)
    (nm / "c.py").write_text("rsa.generate_private_key()\n")
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    assert engine.scan_crypto(pack, [str(tmp_path)]) == []


def test_scan_crypto_weakened_is_info(tmp_path):
    (tmp_path / "h.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    weak = [f for f in engine.scan_crypto(pack, [str(tmp_path)]) if f.category == "quantum-weakened"]
    assert weak and weak[0].severity == "info"  # weakened never fails a scan on its own


def test_scan_crypto_invalid_regex_is_skipped():
    pack = packs.Pack(id="t", name="t",
                      crypto_rules=[packs.CryptoRule(id="bad", name="bad", patterns=("(unclosed",))])
    assert engine.scan_crypto(pack, ["."]) == []  # malformed regex skipped, no crash


def test_cli_pq_scan(tmp_path, capsys):
    (tmp_path / "a.py").write_text("rsa.generate_private_key()\n")
    assert cli.main(["pq-scan", str(tmp_path)]) == 0          # advisory: exit 0 by default
    assert "readiness" in capsys.readouterr().out
    assert cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable"]) == 1


def test_ssh_config_rule(tmp_path):
    (tmp_path / "sshd_config").write_text("KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n")
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    # since 0.2.0 the settings reader (configscan), not a source pattern, reads sshd_config
    from asclepius import cli

    details = [f.detail for f in cli._pq_findings(pack, str(tmp_path))]
    assert details == ["SSH: curve25519-sha256 in KexAlgorithms", "SSH: ecdh-sha2-nistp256 in KexAlgorithms"]


def test_cbom_output_shape(tmp_path):
    (tmp_path / "a.py").write_text("rsa.generate_private_key()\nimport hashlib\nhashlib.md5(b'x')\n")
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    findings = engine.scan_crypto(pack, [str(tmp_path)])
    bom = json.loads(report.format_cbom(findings))
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    assert all(c["type"] == "cryptographic-asset" for c in bom["components"])
    rsa = [c for c in bom["components"] if "RSA" in c["name"]]
    assert rsa and rsa[0]["evidence"]["occurrences"][0]["location"]
    assert rsa[0]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0


def test_cli_pq_scan_cbom(tmp_path, capsys):
    (tmp_path / "a.py").write_text("rsa.generate_private_key()\n")
    assert cli.main(["pq-scan", str(tmp_path), "--format", "cbom"]) == 0
    assert json.loads(capsys.readouterr().out)["bomFormat"] == "CycloneDX"


def test_cert_header_fallback_without_crypto():
    raw = b"-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\n"
    f = engine._analyze_cert(raw, "/x/server.key", have_crypto=False, target="certs")
    assert f is not None and f.category == "quantum-vulnerable"


def test_cert_header_fallback_openssh():
    raw = b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n"
    f = engine._analyze_cert(raw, "/x/id_ed25519", have_crypto=False, target="certs")
    assert f is not None and f.category == "quantum-vulnerable"


def test_case_insensitive_catches_classname(tmp_path):
    # the canonical Python `cryptography` class name (capital E) must not slip through
    (tmp_path / "a.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import ed25519\n"
        "k = ed25519.Ed25519PrivateKey.generate()\n"
    )
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    assert any("Curve25519" in f.detail for f in engine.scan_crypto(pack, [str(tmp_path)]))


def test_jwt_alg_detected(tmp_path):
    (tmp_path / "cfg.json").write_text('{"alg": "RS256", "typ": "JWT"}\n')
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    assert any("JWT" in f.detail for f in engine.scan_crypto(pack, [str(tmp_path)]))


def test_ssh_pubkey_detected(tmp_path):
    (tmp_path / "id_ecdsa.pub").write_text("ecdsa-sha2-nistp256 AAAAE2VjZHNh user@host\n")
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    assert any("SSH classical public key" in f.detail for f in engine.scan_crypto(pack, [str(tmp_path)]))


def test_match_on_overlong_line_reports_file_level(tmp_path, monkeypatch):
    monkeypatch.setattr(engine, "_MAX_LINE", 10)  # force the over-long-line path
    (tmp_path / "min.js").write_text("x" * 40 + "rsa.generate_private_key()" + "y" * 40)
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    findings = engine.scan_crypto(pack, [str(tmp_path)])
    assert findings and any(f.location.endswith("min.js") for f in findings)  # file-level, no :line


def test_cbom_clean_names_and_levels(tmp_path):
    (tmp_path / "a.py").write_text("rsa.generate_private_key()\nimport hashlib\nhashlib.md5(b'x')\n")
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    bom = json.loads(report.format_cbom(engine.scan_crypto(pack, [str(tmp_path)])))
    names = {c["name"] for c in bom["components"]}
    assert "RSA" in names  # clean algorithm name, no "(Shor-breakable)" parenthetical
    by = {c["name"]: c for c in bom["components"]}
    assert by["RSA"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert bom["serialNumber"].startswith("urn:uuid:")
    assert "timestamp" in bom["metadata"]


# --- PQ-safe recognition ---------------------------------------------
def test_pq_safe_recognised_and_nonblocking(tmp_path):
    (tmp_path / "kex.py").write_text(
        "kem = ML-KEM-768\n"
        "sig = ML-DSA-65\n"
    )
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    safe = [f for f in engine.scan_crypto(pack, [str(tmp_path)]) if f.category == "quantum-safe"]
    assert safe and all(f.severity == "info" for f in safe)               # positive, never fails
    assert {"ML-KEM", "ML-DSA"} <= {f.detail.split(" ")[0] for f in safe}
    # PQC must NOT also be flagged as vulnerable DSA (the dsa rule is API-call-specific)
    assert not [f for f in engine.scan_crypto(pack, [str(tmp_path)]) if f.category == "quantum-vulnerable"]


def test_pq_safe_does_not_fail_gate(tmp_path):
    (tmp_path / "ok.py").write_text("use ML-KEM-1024 and Dilithium3 here\n")
    # only PQ-safe usage present -> --fail-on-vulnerable must still pass
    assert cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable"]) == 0


def test_falcon_web_framework_not_flagged_as_pqc(tmp_path):
    # the `falcon` Python web framework must NOT be mistaken for FN-DSA/FALCON
    (tmp_path / "app.py").write_text("import falcon\napi = falcon.App()\n")
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    assert not [f for f in engine.scan_crypto(pack, [str(tmp_path)]) if f.category == "quantum-safe"]


def test_pq_safe_in_cbom(tmp_path):
    (tmp_path / "a.py").write_text("rsa.generate_private_key()\nx = ML-KEM-768\n")
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    bom = json.loads(report.format_cbom(engine.scan_crypto(pack, [str(tmp_path)])))
    safe = [c for c in bom["components"]
            if any(p["value"] == "safe" for p in c["properties"])]
    assert safe                                            # CBOM is a complete inventory
    # 'safe' assets omit the numeric NIST level (param-set-dependent, not inferred)
    assert "algorithmProperties" not in safe[0]["cryptoProperties"]


def test_pack_schema_accepts_status_safe():
    pack = packs.Pack(id="t", name="t",
                      crypto_rules=[packs.CryptoRule(id="mlkem", name="ML-KEM", status="safe",
                                                     patterns=(r"\bML-KEM\b",))])
    errs = packs.validate_data({"id": "t", "name": "t",
                                "crypto_indicators": [{"id": "mlkem", "name": "ML-KEM",
                                                       "status": "safe", "patterns": [r"\bML-KEM\b"]}]})
    assert errs == []
    assert pack.crypto_rules[0].status == "safe"


def test_hybrid_kex_not_double_flagged_as_vulnerable(tmp_path):
    # A hybrid kex token embeds a classical name; it must read as PQ-safe ONLY (no vulnerable
    # double-flag) — the classical substring finding is suppressed by span overlap.
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    for i, tok in enumerate(("X25519MLKEM768", "secp256r1mlkem768", "sntrup761x25519", "x25519-kyber768")):
        d = tmp_path / f"h{i}"
        d.mkdir()
        (d / "kex.conf").write_text(f"KexAlgorithms {tok}\n")
        cats = {f.category for f in engine.scan_crypto(pack, [str(d)])}
        assert cats == {"quantum-safe"}, (tok, cats)


def test_classical_on_same_line_as_pq_comment_still_reported(tmp_path):
    # span-overlap suppression must NOT hide a real classical call that merely shares a line
    # with a PQC mention (e.g. a migration TODO comment).
    (tmp_path / "m.py").write_text("ec.generate_private_key()  # TODO migrate to ML-KEM-768\n")
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    cats = {f.category for f in engine.scan_crypto(pack, [str(tmp_path)])}
    assert "quantum-vulnerable" in cats and "quantum-safe" in cats


def test_no_separator_pqc_names_match(tmp_path):
    # OpenSSL/oqs-provider canonical concatenated forms must be recognised.
    (tmp_path / "a.py").write_text("g = MLKEM768\ns = MLDSA65\nk = mlkem512\nKyber768\nDilithium3\n")
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    safe = {f.detail.split(" ")[0] for f in engine.scan_crypto(pack, [str(tmp_path)]) if f.category == "quantum-safe"}
    assert "ML-KEM" in safe and "ML-DSA" in safe


def test_bare_kyber_dilithium_not_false_positive(tmp_path):
    (tmp_path / "story.txt").write_text("The Enterprise needs dilithium crystals. Project Kyber ships soon.\n")
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    assert not [f for f in engine.scan_crypto(pack, [str(tmp_path)]) if f.category == "quantum-safe"]


def test_status_typo_rejected_structurally():
    # enforced without jsonschema (structural layer), so a typo can't become a wrong category
    errs = packs.validate_data({"id": "t", "name": "t",
                                "crypto_indicators": [{"id": "x", "name": "X", "patterns": ["a"], "status": "safee"}]})
    assert any("status" in e for e in errs)


def test_attest_counts_safe_separately(tmp_path):
    (tmp_path / "a.py").write_text("use ML-KEM-768 and ML-DSA-65 only\n")
    sk = tmp_path / "k.sk"
    pk = tmp_path / "k.pk"
    if cli.main(["keygen", "--secret-out", str(sk), "--public-out", str(pk)]) != 0:
        import pytest
        pytest.skip("signing backend (dilithium-py) not installed")
    out = tmp_path / "att.json"
    assert cli.main(["attest", str(tmp_path), "--secret", str(sk), "-o", str(out)]) == 0
    att = json.loads(out.read_text())
    assert att["quantum_ready"] is True                      # no Shor-breakable crypto
    assert att["summary"]["quantum_safe"] >= 1
    assert att["summary"]["quantum_vulnerable"] == 0
