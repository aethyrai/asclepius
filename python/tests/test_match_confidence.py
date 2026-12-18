"""Match confidence: a hit is actionable ("high") only when its context is live code.

Built from a precision review of 174 actionable findings on real repositories (2026-09-27): most
false positives were comments/docstrings, prose in strings, filename deny-lists and Rust test
modules — and the 5-hits-per-file cap kept docstrings while DROPPING the real calls below them.
Low-confidence hits are still reported (recall unchanged); they just leave the migration worklist.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from asclepius import engine, packs

PQ = packs.load_pack(packs.resolve_pack("pq-readiness"))


@pytest.fixture
def pure_python(monkeypatch):
    monkeypatch.setattr(engine, "_native_core", None)


def _conf(fn: str, line: str, token: str, in_context: bool = False) -> str:
    i = line.lower().index(token.lower())
    return engine._match_confidence(fn, line, i, i + len(token), in_context)


# --- recall guard: real crypto stays actionable -------------------------------------------------------


@pytest.mark.parametrize("fn,line,token", [
    ("a.py", "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)", "rsa"),
    ("a.py", "priv = ed25519.Ed25519PrivateKey.generate()", "ed25519"),
    ("a.py", "k = ec.generate_private_key(ec.SECP256R1())  # P-256 for the device", "ec.generate"),
    ("a.java", 'KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");', "RSA"),
    ("a.java", 'Signature s = Signature.getInstance("SHA256withRSA");', "RSA"),
    ("a.ts", "const { publicKey } = generateKeyPairSync('ed25519')", "ed25519"),
    ("a.ts", "jwtVerify(token, jwks, { algorithms: ['EdDSA'] })", "EdDSA"),
    ("a.ts", 'await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"])', "ECDSA"),
    ("a.go", "priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", "ecdsa"),
    ("a.rs", "let signing_key = ed25519_dalek::SigningKey::generate(&mut rng);", "ed25519"),
    ("a.rs", '#[cfg(feature = "rsa")]', "rsa"),                              # attribute, not a comment
    ("a.c", "#include <openssl/rsa.h>", "rsa"),                              # preprocessor, not a comment
    ("a.sh", "ssh-keygen -t ed25519 -f \"$KEY\" -N ''", "ed25519"),
    ("a.sh", "  --quick-generate-key \"$UID\" ed25519 sign never", "ed25519"),  # `--flag` is code in sh
    ("a.sh", 'run "openssl genrsa -out key.pem 4096"', "rsa"),               # quoted COMMAND stays high
    ("a.sh", 'KEY="$(openssl genrsa 4096 2>/dev/null)"', "rsa"),
    ("a.conf", "ssl_ecdh_curve X25519:prime256v1;", "X25519"),
    ("a.yaml", "algorithm: RS256  # signing alg", "RS256"),                  # comment AFTER the match
    ("a.py", 'url = "https://example.com/rsa"; k = rsa.generate_private_key(3, 2048)', "rsa.generate"),
    ("a.ts", 'await fetch("https://oauth2.example/token"); const signer = createSign("SHA256")', "createSign"),
])
def test_live_crypto_stays_high(fn, line, token):
    assert _conf(fn, line, token) == "high"


# --- algorithm catalogs / UI menus (the mock admin screens) vs real allow-lists -------------------


@pytest.mark.parametrize("fn,line,token,expected", [
    ("f.tsx", '<SelectItem value="ECDSA">ECDSA</SelectItem>', "ECDSA", "low"),
    ("f.tsx", "{ value: 'Ed25519', label: 'Ed25519' },", "Ed25519", "low"),
    ("f.html", '<option value="rsa">RSA 4096</option>', "rsa", "low"),
    ("h.ts", "const validTypes: KeyType[] = ['RSA', 'AES', 'ECDSA', 'ED25519']", "ECDSA", "low"),
    ("t.ts", "export type Alg = 'AES-256-GCM' | 'RSA-4096' | 'ChaCha20-Poly1305' | 'X25519'", "X25519", "low"),
    # real allow-lists / API arguments stay actionable
    ("j.ts", "jwtVerify(token, jwks, { algorithms: ['RS256', 'ES256', 'EdDSA'] })", "EdDSA", "high"),
    ("j.ts", "jwt.verify(token, key, { algorithms: ['HS256', 'RS256'] })", "RS256", "high"),  # HMAC != cipher
    ("w.ts", "crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey'])", "ECDH", "high"),
    ("c.ts", "const k = createCipheriv('aes-256-gcm', key, iv); const s = createSign('SHA256')", "createSign", "high"),
])
def test_catalogs_and_ui_options(fn, line, token, expected):
    assert _conf(fn, line, token) == expected


# --- mentions leave the worklist -------------------------------------------------------------------------


@pytest.mark.parametrize("fn,line,token", [
    ("a.py", "# Ed25519 signing key for the node", "Ed25519"),
    ("a.py", 'issuer_algorithm: str = "unsigned"  # "ml-dsa-65", "ed25519"', "ed25519"),
    ("a.ts", "const sig = verify(msg)  // Ed25519 signature", "Ed25519"),
    ("a.py", 'raise ValueError("Ed25519 signature does not verify against the key")', "Ed25519"),
    ("a.ts", "throw new Error('EdDSA JWT rejected under pq-only mode')", "EdDSA"),
    ("a.sh", 'log "generating intermediate CA CSR (ECDSA-P256)"', "ECDSA"),
    ("a.tsx", "<p>{`When quantum computers break RSA and ECDSA, every credential`}</p>", "RSA"),
    ("a.py", 'BLOCKED = ("id_rsa", "id_ed25519", "id_ecdsa")', "ed25519"),
    ("a.ts", "if (/^id_(rsa|dsa|ecdsa|ed25519)(\\.pub)?$/.test(name)) return true", "ecdsa"),
    ("a.ts", "const m = /Offending (?:key|ECDSA|RSA|ED25519) key/.exec(err)", "RSA"),
    ("a.sql", "-- RSA keys are rotated by the job below", "RSA"),
    ("a.ts", "throw new Error(`PQ minting failed — refusing EdDSA JWT fallback: ${reason}`)", "EdDSA"),
    ("a.ts", "'EdDSA JWT rejected under MCP_AUTH_MODE=pq-only — only ML-DSA VCs are accepted'", "EdDSA"),
    ("a.sh", 'echo "── Generating ${UID_NAME} (ed25519 sign + cv25519 encrypt)"', "ed25519"),
    ("a.rs", "assert!(Suite::from_wire_tag(\"ECDSA-P256\").is_none());", "ECDSA", ),
])
def test_mentions_are_low(fn, line, token):
    in_ctx = fn == "a.rs"  # the Rust case is inside a #[cfg(test)] module
    assert _conf(fn, line, token, in_context=in_ctx) == "low"


def test_comment_syntax_is_language_aware():
    assert "--" not in engine._comment_syntax("x.sh")[0] and "--" in engine._comment_syntax("x.sql")[0]
    assert ";" not in engine._comment_syntax("x.js")[0] and ";" in engine._comment_syntax("x.ini")[0]
    assert "%" not in engine._comment_syntax("x.py")[0] and "%" in engine._comment_syntax("x.tex")[0]
    assert "#" not in engine._comment_syntax("x.c")[0] and "#" in engine._comment_syntax("x.py")[0]
    assert engine._comment_syntax("Makefile") == (("//", "/*", "*", "<!--", "#"), ())
    assert engine._file_ext(".bashrc") == "" and engine._file_ext("A.TAR.GZ") == ".gz"


def test_line_context_python_docstrings_and_strings():
    src = [
        'def f():',
        '    """Sign with the node\'s Ed25519 key.',
        '    Returns an Ed25519 signature."""',
        '    return ed25519.sign(x)',
        "    q = '''multi",
        "    line'''",
        '    s = """one-liner"""',                      # opened AND closed mid-line: not a context
        '    k2 = ec.generate_private_key(c)',
    ]
    assert engine._line_context("m.py", src) == [False, True, True, False, False, True, False, False]


def test_line_context_rust_test_module_to_end_of_file():
    src = ["fn sign() { ed25519::sign() }", "#[cfg(test)]", "mod tests {", "  fn t() {}", "}"]
    assert engine._line_context("lib.rs", src) == [False, True, True, True, True]
    assert engine._line_context("lib.go", src) == [False] * 5


# --- the per-file cap keeps real code -----------------------------------------------------------------


def test_cap_prefers_code_over_docstrings(tmp_path, pure_python):
    doc = "\n".join(['"""Bundles are signed with Ed25519.'] + ["Ed25519 detail line."] * 6 + ['"""'])
    code = "\n".join(f"sig{i} = ed25519.sign(payload{i})" for i in range(3))
    (tmp_path / "bundles.py").write_text(doc + "\n" + code + "\n")
    found = [f for f in engine.scan_crypto(PQ, [str(tmp_path)]) if f.detail.startswith("Ed25519 / Ed448")]
    assert len(found) == engine._MAX_CRYPTO_HITS_PER_RULE_FILE
    high = [f for f in found if f.confidence == "high"]
    assert [int(f.location.rsplit(":", 1)[1]) for f in high] == [9, 10, 11]   # all 3 real calls kept


def test_file_level_fallback_on_long_lines_is_low(tmp_path, pure_python, monkeypatch):
    monkeypatch.setattr(engine, "_MAX_LINE", 40)
    (tmp_path / "bundle.min.js").write_text("var a=" + "x" * 60 + ";crypto.createECDH('prime256v1');\n")
    found = engine.scan_crypto(PQ, [str(tmp_path)])
    assert found and all(f.confidence == "low" and ":" not in Path(f.location).name for f in found)


# --- the native accelerator agrees ------------------------------------------------------------------------


def _fixture(root: Path) -> None:
    (root / "svc.py").write_text(
        '"""Node identity: Ed25519 keys and X25519 exchange."""\n'
        "from cryptography.hazmat.primitives.asymmetric import ed25519, x25519  # Ed25519\n"
        'LOG = "ed25519 signature does not verify here"\n'
        "k = ed25519.Ed25519PrivateKey.generate()\n"
        + "".join(f"s{i} = ed25519.sign(m{i})\n" for i in range(6)))
    (root / "guard.ts").write_text(
        "const DENY = /^id_(rsa|dsa|ecdsa|ed25519)$/\n"
        "const k = generateKeyPairSync('ed25519')  // café Ed25519 ✓\n"
        "throw new Error('EdDSA JWT rejected under pq-only')\n")
    (root / "lib.rs").write_text(
        "use ed25519_dalek::SigningKey;\n#[cfg(test)]\nmod tests {\n  const K: &str = \"ECDSA-P256\";\n}\n")
    (root / "gen.sh").write_text('echo "run: ssh-keygen for the user"\n  --quick-generate-key "$U" ed25519\n')
    (root / "x.c").write_text("#include <openssl/rsa.h>\n")
    (root / "ui.tsx").write_text(
        "<SelectItem value=\"ECDSA\">ECDSA</SelectItem>\n"
        "type A = 'AES-256-GCM' | 'RSA-4096' | 'X25519'\n"
        "jwtVerify(t, k, { algorithms: ['EdDSA'] })\n")


def test_native_matches_python_on_confidence_fixture(tmp_path, monkeypatch):
    pytest.importorskip("asclepius_core", reason="native accelerator not installed")
    _fixture(tmp_path)
    key = lambda f: (f.location, f.category, f.detail, f.confidence)  # noqa: E731
    py = sorted(map(key, engine._scan_crypto_py(PQ, [str(tmp_path)])))
    spans, _unsupported = engine._scan_crypto_native_spans(PQ, [str(tmp_path)])
    nat = sorted(map(key, engine._resolve_hybrid_overlaps(spans)))
    assert nat == py
    assert any(c == "high" for *_x, c in py) and any(c == "low" for *_x, c in py)


def test_native_spans_are_char_offsets(tmp_path):
    pytest.importorskip("asclepius_core", reason="native accelerator not installed")
    (tmp_path / "a.ts").write_text("const note = 'café ✓'; const k = generateKeyPairSync('ed25519')\n")
    spans, _ = engine._scan_crypto_native_spans(PQ, [str(tmp_path)])
    line = (tmp_path / "a.ts").read_text().rstrip("\n")
    for f, start, end in spans:
        if f.detail.startswith("Ed25519 / Ed448"):
            assert line[start:end].lower() == "ed25519"


# --- rules added from a recall review (each was a real miss in a real repository) -----------------


@pytest.mark.parametrize("fn,src,rule", [
    ("jwt.ts", "const signer = createSign('SHA256');\n", "RSA"),
    ("rsa.ts", "const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })\n", "RSA"),
    ("dec.ts", "const out = crypto.privateDecrypt(key, buf)\n", "RSA"),
    ("ec.ts", 'generateKeyPair("ec", { namedCurve: "P-256" }, cb)\n', "Elliptic-curve"),
    ("nostr.py", "def schnorr_sign(message: bytes, private_key: str) -> bytes:\n", "ECDSA"),
    ("setup-pki.sh", 'vault write pki/roles/x key_type="ec" key_bits=256\n', "Elliptic-curve"),
    ("pki.tf", 'key_type = "rsa"\n', "RSA"),
    ("dhparam.pem", "-----BEGIN DH PARAMETERS-----\nMIIBCAKCAQEA\n-----END DH PARAMETERS-----\n", "Diffie-Hellman"),
])
def test_new_rules_find_real_usage(tmp_path, pure_python, fn, src, rule):
    (tmp_path / fn).write_text(src)
    found = [f for f in engine.scan_crypto(PQ, [str(tmp_path)]) if f.detail.startswith(rule)]
    assert found and found[0].confidence == "high" and found[0].category == "quantum-vulnerable"
