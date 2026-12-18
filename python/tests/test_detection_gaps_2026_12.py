"""Detection gaps from the migration-engineer audit of 2026-12-17.

Each line below was in a test estate, and the scan gave no finding for it (or only a lesser one).
Rule packs are data: each gap is closed by a rule or a pattern, and each rule has its lines here.
"""
import json

import pytest

from asclepius import cli, engine, packs

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
NAME = {r.id: r.name for r in PACK.crypto_rules}


def _rules(tmp_path, name: str, text: str) -> dict[str, str]:
    """{rule id: category} of the pattern findings of one file."""
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    out: dict[str, str] = {}
    for f in cli._pq_findings(PACK, str(tmp_path)):
        for rid, rname in NAME.items():
            if f.detail.startswith(rname):
                out[rid] = f.category
    return out


def _deps(tmp_path, name: str, text: str) -> set[str]:
    (tmp_path / name).write_text(text)
    return {f.detail.split(" (")[0] for f in engine.scan_dependency_crypto(PACK, [str(tmp_path)])}


# --- pycryptodome, Java XDH ----------------------------------------------------------------------
@pytest.mark.parametrize(("line", "rule"), [
    ("from Crypto.PublicKey import RSA", "rsa"),
    ("from Cryptodome.PublicKey import RSA, ECC", "rsa"),
    ("key = RSA.import_key(open('k.pem').read())", "rsa"),
    ("key = RSA.importKey(data)", "rsa"),
    ("cipher = PKCS1_OAEP.new(key)", "rsa"),
    ("signer = pkcs1_15.new(key)", "rsa-signature"),
    ("from Crypto.Cipher import PKCS1_v1_5", "rsa"),
    ("from Crypto.PublicKey import DSA", "dsa"),
    ("signer = DSS.new(key, 'fips-186-3')", "dsa"),
    ("key = ECC.generate(curve='P-256')", "ecc"),
    ("from Crypto.PublicKey import ECC", "ecc"),
    ('KeyAgreement ka = KeyAgreement.getInstance("XDH");', "curve25519"),
])
def test_source_apis(tmp_path, line, rule):
    assert _rules(tmp_path, "app.py" if "getInstance" not in line else "A.java", line + "\n").get(rule) == \
        "quantum-vulnerable"


# --- infrastructure as code ----------------------------------------------------------------------
@pytest.mark.parametrize(("name", "text"), [
    ("tf/main.tf", 'resource "tls_private_key" "ca" {\n  algorithm = "RSA"\n  rsa_bits = 4096\n}\n'),
    ("tf/main.tf", 'resource "tls_private_key" "k" {\n  algorithm = "ECDSA"\n}\n'),
    ("tf/main.tf", 'resource "tls_private_key" "k" {\n  algorithm = "ED25519"\n}\n'),
    ("tf/acm.tf", 'resource "aws_acm_certificate" "w" {\n  key_algorithm = "RSA_2048"\n}\n'),
    ("k8s/cert.yaml", "kind: Certificate\nspec:\n  privateKey:\n    algorithm: RSA\n    size: 2048\n"),
    ("k8s/cert.yaml", "kind: Certificate\nspec:\n  privateKey:\n    algorithm: ECDSA\n"),
    ("k8s/cert.yaml", 'spec:\n  privateKey:\n    algorithm: "Ed25519"\n'),
    ("tf/lb.tf", 'resource "aws_lb_listener" "h" {\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n}\n'),
    ("cfn/lb.yaml", "Properties:\n  SslPolicy: ELBSecurityPolicy-2016-08\n"),
])
def test_infrastructure_as_code(tmp_path, name, text):
    assert "quantum-vulnerable" in _rules(tmp_path, name, text).values()


def test_an_aws_post_quantum_tls_policy_is_safe(tmp_path):
    rules = _rules(tmp_path, "tf/lb.tf", 'ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"\n')
    assert rules == {"iac-tls-policy-pq": "quantum-safe"}


@pytest.mark.parametrize("text", ['min_tls_version = "TLS_1_0"\n', 'minimum_tls_version = "1.1"\n'])
def test_an_old_minimum_tls_version_in_iac_is_weakened(tmp_path, text):
    assert _rules(tmp_path, "tf/ssl.tf", text) == {"iac-tls-version": "quantum-weakened"}


def test_a_modern_minimum_tls_version_is_not_a_finding(tmp_path):
    assert _rules(tmp_path, "tf/ssl.tf", 'min_tls_version = "TLS_1_2"\n') == {}


# --- TLS settings in source code -----------------------------------------------------------------
@pytest.mark.parametrize(("name", "line", "rule"), [
    ("tls.go", "CurvePreferences: []tls.CurveID{tls.CurveP256, tls.CurveP384},", "ecc"),
    ("tls.go", "CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},", "tls-suite"),
    ("Tls.java", 'String[] s = {"TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"};', "tls-suite"),
    ("srv.py", 'ctx.set_ciphers("ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384")', "tls-suite"),
    ("Srv.cs", "TlsCipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384", "tls-suite"),
])
def test_tls_settings_in_source(tmp_path, name, line, rule):
    assert _rules(tmp_path, name, line + "\n").get(rule) == "quantum-vulnerable"


def test_a_tls13_suite_name_is_not_a_classical_suite(tmp_path):
    assert "tls-suite" not in _rules(tmp_path, "tls.go", "s := tls.TLS_AES_256_GCM_SHA384\n")


# --- DNSSEC --------------------------------------------------------------------------------------
@pytest.mark.parametrize(("name", "text"), [
    ("db.example.com", "example.com. 3600 IN DNSKEY 257 3 8 AwEAAc3w...\n"),
    ("db.example.com", "example.com. IN DNSKEY 256 3 13 mdsswUyr3D...\n"),
    ("keys.sh", "dnssec-keygen -a RSASHA256 -b 2048 -n ZONE example.com\n"),
    ("keys.sh", "dnssec-keygen -a ECDSAP256SHA256 -f KSK example.com\n"),
    ("knot.conf", "policy:\n  - id: default\n    algorithm: ecdsap256sha256\n"),
    ("Kexample.com.+008+12345.private", "Private-key-format: v1.3\nAlgorithm: 8 (RSASHA256)\n"),
])
def test_dnssec_keys(tmp_path, name, text):
    assert _rules(tmp_path, name, text).get("dnssec") == "quantum-vulnerable"


# --- code and firmware signing -------------------------------------------------------------------
@pytest.mark.parametrize("line", [
    "cosign sign --key cosign.key ghcr.io/acme/app:1.0",
    "cosign sign-blob --key k.key release.tar.gz",
    "signtool sign /fd SHA256 /f cert.pfx app.exe",
    'codesign --force -s "Developer ID Application: Acme" App.app',
    "sbsign --key db.key --cert db.crt --output vmlinuz.signed vmlinuz",
    "osslsigncode sign -certs c.pem -key k.pem -in a.exe -out b.exe",
    "jarsigner -keystore ks.jks app.jar mykey",
    "apksigner sign --ks release.jks app.apk",
    "scripts/sign-file sha256 signing_key.pem signing_key.x509 module.ko",
    "minisign -Sm release.tar.gz",
    "signify -S -s key.sec -m release.tar.gz",
])
def test_code_and_firmware_signing(tmp_path, line):
    assert _rules(tmp_path, "release.sh", line + "\n").get("code-signing") == "quantum-vulnerable"


def test_code_signing_advice_names_the_post_quantum_algorithms():
    [rule] = [r for r in PACK.crypto_rules if r.id == "code-signing"]
    assert "LMS" in rule.advice and "XMSS" in rule.advice and "ML-DSA" in rule.advice


# --- stateful hash-based signatures (SP 800-208) -------------------------------------------------
@pytest.mark.parametrize("line", [
    "ok = hss_validate_signature(pub, msg, len, sig, 0);",
    "hss_generate_private_key(rand, levels, lm_type, ots_type, update, ctx, priv, len, aux, 0, 0);",
    "xmss_sign(sk, sm, &smlen, m, mlen);",
    "xmssmt_keypair(pk, sk, oid);",
    "LMSSigner signer = new LMSSigner();",
    "XMSSPrivateKeyParameters priv = kp.getPrivate();",
    "params = LMS_SHA256_M32_H10",
    "alg := LMOTS_SHA256_N32_W8",
])
def test_stateful_hash_based_signatures_are_post_quantum(tmp_path, line):
    assert _rules(tmp_path, "fw.c", line + "\n") == {"pq-stateful-hbs": "quantum-safe"}


@pytest.mark.parametrize("line", ["Our LMS portal logs you in.", "class LmsCourse:"])
def test_a_learning_management_system_is_not_lms(tmp_path, line):
    assert _rules(tmp_path, "notes.py", line + "\n") == {}


# --- dependencies --------------------------------------------------------------------------------
def test_composer_json_is_read(tmp_path):
    text = json.dumps({"require": {"php": ">=8.1", "phpseclib/phpseclib": "^3.0"},
                       "require-dev": {"firebase/php-jwt": "^6.0"}})
    assert _deps(tmp_path, "composer.json", text) == {"phpseclib/phpseclib", "firebase/php-jwt"}


def test_a_broken_composer_json_gives_no_dependency(tmp_path):
    assert _deps(tmp_path, "composer.json", "{not json") == set()
    assert _deps(tmp_path, "composer.json", "[1, 2]") == set()


def test_a_go_module_with_a_major_version_suffix_is_matched(tmp_path):
    text = "module x\n\nrequire (\n\tgithub.com/golang-jwt/jwt/v5 v5.2.0\n\tgithub.com/go-jose/go-jose/v4 v4.0.1\n)\n"
    assert _deps(tmp_path, "go.mod", text) == {"github.com/golang-jwt/jwt", "github.com/go-jose/go-jose"}


@pytest.mark.parametrize(("name", "text", "dep"), [
    ("package.json", '{"dependencies": {"ssh2": "^1.15.0"}}', "ssh2"),
    ("pom.xml", "<dependency><artifactId>nimbus-jose-jwt</artifactId></dependency>", "nimbus-jose-jwt"),
    ("pom.xml", "<dependency><artifactId>jjwt-impl</artifactId></dependency>", "jjwt-impl"),
    ("composer.json", '{"require": {"lcobucci/jwt": "^5"}}', "lcobucci/jwt"),
])
def test_more_classical_libraries(tmp_path, name, text, dep):
    assert dep in _deps(tmp_path, name, text)
