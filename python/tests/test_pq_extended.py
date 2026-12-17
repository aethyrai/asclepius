"""Extended pq-scan coverage: dedup, confidence, suppression, self-skip, multi-ecosystem
dependency manifests, more languages, JWK/SSH, richer certificate analysis, and AST mode."""

import json

import pytest

from asclepius import cli, engine, packs, report, rollup

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))


def _scan(tmp_path):
    return engine.scan_crypto(PACK, [str(tmp_path)])


def _cats(findings):
    return {f.category for f in findings}


# --- cert/regex dedup (an EC key counted twice) ----------------------------------
def test_resolve_cert_overlaps_drops_duplicate_key_file(tmp_path):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "server.key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,  # emits "BEGIN EC PRIVATE KEY" (regex bait)
        serialization.NoEncryption(),
    ))
    crypto = engine.scan_crypto(PACK, [str(tmp_path)])
    certs = engine.scan_certificates([str(tmp_path)])
    assert crypto and certs  # both passes independently flag the same file
    merged = engine.resolve_cert_overlaps(crypto, certs)
    locs = [m.location for m in merged if "server.key" in m.location]
    assert len(locs) == 1                       # counted once, not twice
    assert "EC-secp256r1" in merged[0].detail   # the parsed (more informative) one survives


# --- confidence labelling ---------------------------------------------------
def test_comment_line_is_low_confidence(tmp_path):
    (tmp_path / "a.py").write_text("# rsa.generate_private_key() is deprecated here\n")
    findings = _scan(tmp_path)
    assert findings and all(f.confidence == "low" for f in findings)


def test_code_line_is_high_confidence(tmp_path):
    (tmp_path / "a.py").write_text("rsa.generate_private_key()\n")
    findings = _scan(tmp_path)
    assert findings and findings[0].confidence == "high"


# --- inline suppression -----------------------------------------------------
def test_inline_suppression_regex(tmp_path):
    (tmp_path / "a.py").write_text(
        "rsa.generate_private_key()  # pq-allow: legacy, tracked in TICKET-9\n"
        "ec.generate_private_key()\n"
    )
    cats = _cats(_scan(tmp_path))
    assert "quantum-vulnerable" in cats
    locs = {f.location.split(":")[-1] for f in _scan(tmp_path)}
    assert "1" not in locs and "2" in locs   # line 1 suppressed, line 2 kept


def test_inline_suppression_nopq_token(tmp_path):
    (tmp_path / "a.go").write_text('import "crypto/rsa" // nopq vendored\n')
    assert _scan(tmp_path) == []


def test_ast_mode_honours_suppression(tmp_path):
    (tmp_path / "a.py").write_text(
        "import rsa\n"
        "rsa.newkeys(2048)  # pq-allow\n"
        "rsa.newkeys(4096)\n"
    )
    findings = engine.scan_crypto_ast(PACK, [str(tmp_path)])
    lines = {f.location.split(":")[-1] for f in findings}
    assert lines == {"3"}   # line 2 suppressed, line 3 reported


# --- self-referential noise --------------------------------------------
def test_rule_definition_file_is_skipped(tmp_path):
    # a copy of a pack defining the rules must not trip its own pattern text
    pack_yaml = (tmp_path / "my.pack.yaml")
    pack_yaml.write_text(
        "id: x\nname: x\ncrypto_indicators:\n"
        "  - id: rsa\n    name: RSA\n    patterns: ['rsa\\.generate_private_key', 'BEGIN RSA PRIVATE KEY']\n"
    )
    assert _scan(tmp_path) == []


def test_pack_sh_file_is_skipped(tmp_path):
    (tmp_path / "campaign.pack.sh").write_text("MAL='rsa.generate_private_key'\nBEGIN RSA PRIVATE KEY\n")
    assert _scan(tmp_path) == []


# --- additional dependency manifests (recall) ----------------------------
def _dep_names(tmp_path):
    return {f.detail.split(" ")[0] for f in engine.scan_dependency_crypto(PACK, [str(tmp_path)])}


def test_pyproject_pep621_and_poetry(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\n'
        'dependencies = ["cryptography>=41", "requests", "PyJWT==2.8"]\n'
        'keywords = ["cryptography"]\n'                # must NOT be read as a dependency
        '[tool.poetry.dependencies]\n'
        'python = "^3.9"\n'
        'paramiko = "^3.0"\n'
    )
    names = _dep_names(tmp_path)
    assert {"cryptography", "pyjwt", "paramiko"} <= names
    assert "requests" not in names


def test_pipfile(tmp_path):
    (tmp_path / "Pipfile").write_text('[packages]\npynacl = "*"\nflask = "*"\n')
    assert "pynacl" in _dep_names(tmp_path)


def test_setup_cfg(tmp_path):
    (tmp_path / "setup.cfg").write_text(
        "[options]\ninstall_requires =\n    ecdsa>=0.18\n    click\n"
    )
    assert "ecdsa" in _dep_names(tmp_path)


def test_cargo_toml(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        '[dependencies]\nrsa = "0.9"\ned25519-dalek = "2"\nserde = "1"\n'
    )
    names = _dep_names(tmp_path)
    assert {"rsa", "ed25519-dalek"} <= names and "serde" not in names


def test_go_mod(tmp_path):
    (tmp_path / "go.mod").write_text(
        "module x\n\nrequire (\n\tgolang.org/x/crypto v0.17.0\n\tgithub.com/foo/bar v1.0.0\n)\n"
    )
    assert "golang.org/x/crypto" in _dep_names(tmp_path)


def test_pom_and_gradle(tmp_path):
    (tmp_path / "pom.xml").write_text(
        "<project><dependencies><dependency>"
        "<groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId>"
        "</dependency></dependencies></project>"
    )
    assert "bcprov-jdk18on" in _dep_names(tmp_path)
    (tmp_path / "pom.xml").unlink()
    (tmp_path / "build.gradle").write_text(
        "dependencies {\n  implementation 'org.bouncycastle:bcprov-jdk18on:1.77'\n}\n"
    )
    assert "bcprov-jdk18on" in _dep_names(tmp_path)


def test_csproj(tmp_path):
    (tmp_path / "App.csproj").write_text(
        '<Project><ItemGroup>'
        '<PackageReference Include="BouncyCastle.Cryptography" Version="2.2.1" />'
        '</ItemGroup></Project>'
    )
    assert "BouncyCastle.Cryptography" in _dep_names(tmp_path)


def test_gemfile(tmp_path):
    (tmp_path / "Gemfile").write_text('source "https://rubygems.org"\ngem "jwt"\ngem "rails"\n')
    names = _dep_names(tmp_path)
    assert "jwt" in names and "rails" not in names


# --- more languages in source rules -----------------------------------------
@pytest.mark.parametrize("fn,src,expect", [
    ("App.cs", "var r = new RSACryptoServiceProvider(2048);", "RSA"),
    ("App.cs", "var e = ECDsa.Create();", "ECDSA"),
    ("App.cs", "var c = new TripleDESCryptoServiceProvider();", "symmetric"),
    ("lib.rs", "use rsa::RsaPrivateKey;", "RSA"),
    ("lib.rs", "let k = p256::ecdsa::SigningKey::random(&mut rng);", "Elliptic-curve"),
    ("app.rb", "key = OpenSSL::PKey::RSA.new(2048)", "RSA"),
    ("app.rb", "d = Digest::MD5.hexdigest(x)", "Legacy hash"),
    ("a.php", "$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC]);", "Elliptic-curve"),
])
def test_language_patterns(tmp_path, fn, src, expect):
    (tmp_path / fn).write_text(src + "\n")
    assert any(expect in f.detail for f in _scan(tmp_path)), (fn, src)


@pytest.mark.parametrize("fn,src,expect", [
    # PQ-readiness recall: real-world idioms that were false negatives until pass 9. A miss here =
    # a repo wrongly told it's "PQ-ready", so the migration plan is incomplete.
    ("a.js", 'crypto.subtle.generateKey({name:"RSA-OAEP", modulusLength:2048}, true, ["sign"])', "RSA"),
    ("a.js", 'crypto.subtle.sign({name:"ECDSA", hash:"SHA-256"}, k, d)', "ECDSA"),
    ("p.py", 'jwt.encode(payload, key, algorithm="RS256")', "JWT"),
    ("p.py", 'jwt.decode(tok, key, algorithms=["ES384"])', "JWT"),
    ("h.c", "EC_KEY_generate_key(eckey);", "Elliptic-curve"),
    ("hsm.c", "m.mechanism = CKM_RSA_PKCS_KEY_PAIR_GEN;", "RSA"),
    ("hsm.c", "m.mechanism = CKM_EC_KEY_PAIR_GEN;", "Elliptic-curve"),
    ("hsm.c", "m.mechanism = CKM_DSA_KEY_PAIR_GEN;", "DSA"),
    ("App.cs", "using (var rsa = new RSACng()) { }", "RSA"),
    ("App.cs", "var k = CngKey.Create(CngAlgorithm.ECDsaP256);", "ECDSA"),
    ("svc.ex", ":crypto.generate_key(:rsa, {2048, 65537})", "RSA"),
    ("svc.ex", ":crypto.generate_key(:dss, params)", "DSA"),
])
def test_pq_readiness_recall_idioms(tmp_path, fn, src, expect):
    (tmp_path / fn).write_text(src + "\n")
    assert any(expect in f.detail for f in _scan(tmp_path)), (fn, src)


@pytest.mark.parametrize("src", [
    # PQ-*safe* recall: PQC-in-use must be detected, else migration progress is UNDER-reported.
    "OQS_SIG_alg_dilithium_3;", "OQS_KEM_alg_kyber_768;",          # liboqs constants
    "int nid = NID_MLKEM768;", "int n = NID_MLDSA65;",              # AWS-LC / BoringSSL
    "MLDSASigner s = new MLDSASigner();", "DilithiumSigner s;",     # Bouncy Castle
    "KyberKEMGenerator g;", "MLKEMGenerator g;", "SPHINCSPlusSigner s;", "FalconSigner s;",
    'group = "p384_mlkem1024"', "ML-KEM-768", "Dilithium2", "MLKEM768",  # spellings / hybrid
])
def test_pq_safe_recall(tmp_path, src):
    (tmp_path / "a.txt").write_text(src + "\n")
    assert any(f.category == "quantum-safe" for f in engine.scan_crypto(PACK, [str(tmp_path)])), src


@pytest.mark.parametrize("src", [
    "The Enterprise needs dilithium crystals to reach warp.",   # Star Trek
    "import falcon\napi = falcon.App()",                        # Falcon web framework
    "Project Kyber ships next quarter, the captain said.",      # surname/project name
    "the falcon framework is fast",
])
def test_pq_safe_no_false_positive(tmp_path, src):
    (tmp_path / "a.txt").write_text(src + "\n")
    assert not [f for f in engine.scan_crypto(PACK, [str(tmp_path)]) if f.category == "quantum-safe"], src


def test_ecdsa_dotnet_not_misclassified_as_dsa(tmp_path):
    # regression: case-insensitive `DSA.Create` must not match `ECDsa.Create`
    (tmp_path / "App.cs").write_text("var e = ECDsa.Create();\n")
    details = [f.detail for f in _scan(tmp_path)]
    assert any(d.startswith("ECDSA") for d in details)
    assert not any("DSA signatures" in d for d in details)


# --- JWK + SSH private keys --------------------------------------------------
def test_jwk_kty(tmp_path):
    (tmp_path / "jwks.json").write_text('{"keys":[{"kty":"RSA","n":"..","e":"AQAB"}]}\n')
    assert any("JSON Web Key" in f.detail for f in _scan(tmp_path))


def test_ssh_private_key_by_filename(tmp_path):
    (tmp_path / "id_ed25519").write_text(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"
    )
    assert any("SSH classical private key" in f.detail for f in _scan(tmp_path))


# --- richer certificate analysis --------------------------------------------
def _self_signed(tmp_path, name, year):
    from datetime import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nm = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (x509.CertificateBuilder().subject_name(nm).issuer_name(nm)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(datetime(2020, 1, 1)).not_valid_after(datetime(year, 1, 1))
            .sign(key, hashes.SHA256()))
    p = tmp_path / f"{name}.pem"
    p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return p


def test_cert_reports_signature_algorithm(tmp_path):
    pytest.importorskip("cryptography")
    _self_signed(tmp_path, "shortlived", 2026)
    f = engine.scan_certificates([str(tmp_path)])[0]
    assert "signed with" in f.detail and "RSA" in f.detail


def test_cert_long_validity_flags_the_deadline(tmp_path):
    """A long-lived key stays trusted after the deadline: a forgery risk, not harvest-now-decrypt-later."""
    pytest.importorskip("cryptography")
    _self_signed(tmp_path, "longlived", 2035)
    f = engine.scan_certificates([str(tmp_path)])[0]
    assert "still trusted after the migration deadline" in f.detail
    assert "harvest-now-decrypt-later" not in f.detail


def test_cert_short_validity_no_horizon_note(tmp_path):
    pytest.importorskip("cryptography")
    _self_signed(tmp_path, "shortlived", 2026)
    f = engine.scan_certificates([str(tmp_path)])[0]
    assert "migration deadline" not in f.detail


def test_pkcs12_keystore_parsed(tmp_path):
    pytest.importorskip("cryptography")
    from datetime import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nm = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "p12")])
    cert = (x509.CertificateBuilder().subject_name(nm).issuer_name(nm)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(datetime(2020, 1, 1)).not_valid_after(datetime(2026, 1, 1))
            .sign(key, hashes.SHA256()))
    blob = pkcs12.serialize_key_and_certificates(b"k", key, cert, None, serialization.NoEncryption())
    (tmp_path / "store.p12").write_bytes(blob)
    f = engine.scan_certificates([str(tmp_path)])[0]
    assert "PKCS#12" in f.detail and "RSA-2048" in f.detail


def test_java_keystore_flagged_low_confidence(tmp_path):
    (tmp_path / "keys.jks").write_bytes(b"\xfe\xed\xfe\xed" + b"\x00" * 64)  # JKS magic + junk
    findings = engine.scan_certificates([str(tmp_path)])
    assert findings and findings[0].confidence == "low"
    assert "keystore" in findings[0].detail.lower()


# --- AST mode ----------------------------------------------------------------
def test_ast_resolves_import_alias(tmp_path):
    (tmp_path / "a.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa as r\n"
        "r.generate_private_key(key_size=2048)\n"
    )
    findings = engine.scan_crypto_ast(PACK, [str(tmp_path)])
    assert any("RSA" in f.detail for f in findings)


def test_ast_ignores_comment_and_string(tmp_path):
    (tmp_path / "a.py").write_text(
        "x = 'rsa.generate_private_key()'   # a string, not a call\n"
        "# ec.generate_private_key() in a comment\n"
        "y = 1\n"
    )
    assert engine.scan_crypto_ast(PACK, [str(tmp_path)]) == []


def test_ast_detects_hashlib_new_arg(tmp_path):
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.new('md5')\n")
    findings = engine.scan_crypto_ast(PACK, [str(tmp_path)])
    assert any("Legacy hash" in f.detail for f in findings)


def test_ast_cli_flag_excludes_py_from_regex(tmp_path, capsys):
    # with --ast, a Python file is scanned once (AST), not twice (AST + regex)
    (tmp_path / "a.py").write_text("rsa.generate_private_key()\n")
    assert cli.main(["pq-scan", str(tmp_path), "--ast", "--fail-on-vulnerable", "--format", "json"]) == 1
    out = json.loads(capsys.readouterr().out)
    rsa_hits = [f for f in out["findings"] if "RSA" in f["detail"] and "a.py" in f["location"]]
    assert len(rsa_hits) == 1


# --- output enrichment: CWE + confidence ------------------------------------
def test_sarif_includes_cwe_tags(tmp_path):
    (tmp_path / "a.py").write_text("rsa.generate_private_key()\n")
    findings = engine.scan_crypto(PACK, [str(tmp_path)])
    sarif = json.loads(report.format_sarif(PACK, findings))
    rules = {r["id"]: r for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    tags = rules["quantum-vulnerable"]["properties"]["tags"]
    assert "external/cwe/cwe-327" in tags
    assert rules["quantum-vulnerable"]["properties"]["cwe"] == ["CWE-327"]


def test_json_confidence_present_only_when_low(tmp_path):
    (tmp_path / "a.py").write_text(
        "rsa.generate_private_key()\n"
        "# ec.generate_private_key() commented\n"
    )
    findings = engine.scan_crypto(PACK, [str(tmp_path)])
    result = report.build_result(PACK, findings, ["codebase"])
    by_line = {f["location"].split(":")[-1]: f for f in result["findings"]}
    assert "confidence" not in by_line["1"]            # high ⇒ omitted
    assert by_line["2"]["confidence"] == "low"


def test_cbom_includes_dependency_crypto(tmp_path):
    # the CBOM must be a COMPLETE bill of materials: source crypto + libraries that bring crypto in.
    (tmp_path / "requirements.txt").write_text("cryptography==41.0.7\npyjwt==2.8.0\nrequests==2.31.0\n")
    (tmp_path / "app.py").write_text("rsa.generate_private_key()\n")
    findings = (engine.scan_crypto(PACK, [str(tmp_path)])
                + engine.scan_dependency_crypto(PACK, [str(tmp_path)]))
    bom = json.loads(report.format_cbom(findings))
    libs = {c["name"] for c in bom["components"] if c["type"] == "library"}
    assets = {c["name"] for c in bom["components"] if c["type"] == "cryptographic-asset"}
    assert "RSA" in assets                                  # source-level crypto
    assert {"cryptography", "pyjwt"} <= libs                # dependency-provided crypto
    assert "requests" not in libs                           # non-crypto dep excluded
    dep = next(c for c in bom["components"] if c["name"] == "cryptography")
    assert any(p["name"] == "asclepius:quantum-status" and p["value"] == "dependency"
               for p in dep["properties"])


def test_cbom_carries_confidence(tmp_path):
    (tmp_path / "a.py").write_text("rsa.generate_private_key()\n")
    findings = engine.scan_crypto(PACK, [str(tmp_path)])
    bom = json.loads(report.format_cbom(findings))
    rsa = [c for c in bom["components"] if c["name"] == "RSA"][0]
    assert any(p["name"] == "asclepius:confidence" and p["value"] == "high"
               for p in rsa["properties"])


# --- low-confidence is advisory: reported, but never fails the gate ----------
def test_low_confidence_does_not_fail_gate(tmp_path):
    # the only vulnerable match is on a comment line (low confidence) → advisory, exit 0
    (tmp_path / "a.py").write_text("# legacy: rsa.generate_private_key() removed\n")
    assert cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable"]) == 0


def test_high_confidence_still_fails_gate(tmp_path):
    (tmp_path / "a.py").write_text("rsa.generate_private_key()\n")
    assert cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable"]) == 1


def test_low_confidence_only_scan_is_clean_in_json(tmp_path):
    # full-line comment ⇒ low confidence (the heuristic is line-level; trailing inline comments
    # in non-Python sources are not detected — use --ast for Python, # pq-allow otherwise)
    (tmp_path / "a.py").write_text("# ec.generate_private_key() was removed here\n")
    findings = engine.scan_crypto(PACK, [str(tmp_path)])
    assert findings and all(f.confidence == "low" for f in findings)
    result = report.build_result(PACK, findings, ["codebase"])
    assert result["clean"] is True and result["indicators_found"] == 0


def test_rollup_fleet_gate_ignores_low_confidence(tmp_path):
    # a fleet whose only failing-severity finding is low-confidence must not trip the gate
    low = {"tool": "asclepius", "version": "0.1.0", "pack": "pq-readiness",
           "targets_scanned": ["codebase"], "indicators_found": 0, "clean": True,
           "findings": [{"severity": "high", "category": "quantum-vulnerable",
                         "detail": "RSA", "confidence": "low", "pack_id": "pq-readiness"}]}
    (tmp_path / "r.json").write_text(json.dumps(low))
    agg = rollup.aggregate([str(tmp_path)])
    assert agg["totals"]["by_severity"]["high"] == 1        # still tallied in the breakdown
    assert agg["totals"]["failing_indicators"] == 0         # but not a gating indicator
    assert cli.main(["rollup", str(tmp_path)]) == 0
