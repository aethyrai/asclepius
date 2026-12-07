"""Precision/recall benchmark for pq-scan over a labeled corpus.

This operationalizes "how accurate is the detector?": a curated set of POSITIVES (each must be
found, in the expected category) and DECOYS (each must stay clean — no false positive). It prints
a scorecard and asserts thresholds, so a regression that drops recall or invents false positives
fails CI instead of silently degrading. Grow the corpus as new patterns/languages are added.
"""

from asclepius import engine, packs

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))

# (label, filename, source, expected category). Category: vulnerable | weakened | safe.
POSITIVES = [
    # --- Shor-breakable across languages ---
    ("py-rsa", "a.py", "rsa.generate_private_key()", "quantum-vulnerable"),
    ("py-ec", "a.py", "ec.generate_private_key()", "quantum-vulnerable"),
    ("py-ed25519", "a.py", "ed25519.Ed25519PrivateKey.generate()", "quantum-vulnerable"),
    ("py-dsa", "a.py", "dsa.generate_private_key()", "quantum-vulnerable"),
    ("py-dh", "a.py", "dh.generate_parameters(generator=2, key_size=2048)", "quantum-vulnerable"),
    ("go-rsa", "m.go", 'import "crypto/rsa"', "quantum-vulnerable"),
    ("go-ecdsa", "m.go", 'import "crypto/ecdsa"', "quantum-vulnerable"),
    ("java-rsa", "A.java", 'KeyPairGenerator.getInstance("RSA")', "quantum-vulnerable"),
    ("java-ecdsa", "A.java", 'Signature.getInstance("SHA256withECDSA")', "quantum-vulnerable"),
    ("dotnet-rsa", "A.cs", "new RSACryptoServiceProvider(2048)", "quantum-vulnerable"),
    ("dotnet-ecdsa", "A.cs", "ECDsa.Create()", "quantum-vulnerable"),
    ("rust-rsa", "l.rs", "use rsa::RsaPrivateKey;", "quantum-vulnerable"),
    ("rust-p256", "l.rs", "p256::ecdsa::SigningKey::random(&mut r);", "quantum-vulnerable"),
    ("ruby-rsa", "a.rb", "OpenSSL::PKey::RSA.new(2048)", "quantum-vulnerable"),
    ("php-ec", "a.php", "openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC])", "quantum-vulnerable"),
    ("jwt-alg", "t.json", '{"alg": "RS256"}', "quantum-vulnerable"),
    ("jwk-kty", "jwks.json", '{"kty": "EC"}', "quantum-vulnerable"),
    ("ssh-pub", "id_ecdsa.pub", "ecdsa-sha2-nistp256 AAAA user@h", "quantum-vulnerable"),
    ("ssh-priv", "id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----", "quantum-vulnerable"),
    # --- Grover-weakened / legacy ---
    ("md5", "a.py", "hashlib.md5(b'x')", "quantum-weakened"),
    ("sha1-node", "a.js", "crypto.createHash('sha1')", "quantum-weakened"),
    ("3des", "A.java", 'Cipher.getInstance("DESede/CBC/PKCS5Padding")', "quantum-weakened"),
    ("rc4", "a.py", "cipher = ARC4.new(key)", "quantum-weakened"),
    # --- already post-quantum (positive signal, must read as safe not vulnerable) ---
    ("mlkem", "k.py", 'kem = "ML-KEM-768"', "quantum-safe"),
    ("mldsa", "k.py", 'sig = "ML-DSA-65"', "quantum-safe"),
    ("hybrid", "k.conf", "KexAlgorithms X25519MLKEM768", "quantum-safe"),
]

# (label, filename, source) — each must produce ZERO findings.
DECOYS = [
    ("scifi-dilithium", "story.txt", "The Enterprise needs dilithium crystals to reach warp."),
    ("scifi-kyber", "story.txt", "Project Kyber ships next quarter, said the captain."),
    ("comment-py", "a.py", "y = 1  # we used to call rsa.generate_private_key() here"),
    ("string-only", "a.py", "DOC = 'example: ec.generate_private_key()'  # docs"),
    ("falcon-web", "app.py", "import falcon\napi = falcon.App()"),
    ("plain-code", "a.py", "def add(a, b):\n    return a + b"),
    ("aes256-ok", "a.py", "cipher = 'AES-256-GCM'"),
    ("suppressed", "a.py", "rsa.generate_private_key()  # pq-allow: legacy, ticketed"),
]

# A decoy that must be PRUNED, not merely unmatched: vendored crypto under node_modules.
VENDORED = ("node_modules/evil/x.py", "rsa.generate_private_key()")


def _scan_dir(tmp_path):
    """The full --ast CLI composition: regex (AST-owned rules skipped on *.py) + AST pass.
    Exercises the additive path, which must keep full recall (regex still covers RC4/ML-KEM/JWK
    on Python, AST upgrades the 6 semantic rules)."""
    crypto = engine.scan_crypto(PACK, [str(tmp_path)], exclude_py_rule_ids=engine.AST_RULE_IDS)
    crypto += engine.scan_crypto_ast(PACK, [str(tmp_path)])
    return crypto


def _build_corpus(tmp_path):
    for i, (_label, fn, src, _cat) in enumerate(POSITIVES):
        d = tmp_path / f"pos{i}"
        d.mkdir()
        (d / fn).write_text(src + "\n")
    for i, (_label, fn, src) in enumerate(DECOYS):
        d = tmp_path / f"neg{i}"
        d.mkdir()
        (d / fn).write_text(src + "\n")
    vd = tmp_path / "vend"
    (vd / "node_modules" / "evil").mkdir(parents=True)
    (vd / "node_modules" / "evil" / "x.py").write_text(VENDORED[1] + "\n")


def test_benchmark_precision_recall(tmp_path, capsys):
    _build_corpus(tmp_path)

    # Recall: every positive must be detected in its expected category.
    missed = []
    for i, (label, _fn, _src, cat) in enumerate(POSITIVES):
        cats = {f.category for f in _scan_dir(tmp_path / f"pos{i}")}
        if cat not in cats:
            missed.append((label, cat, sorted(cats)))
    recall = 1 - len(missed) / len(POSITIVES)

    # PQ-safe positives must NOT also be reported as vulnerable (double-flag check).
    safe_doubleflag = []
    for i, (label, _fn, _src, cat) in enumerate(POSITIVES):
        if cat == "quantum-safe":
            cats = {f.category for f in _scan_dir(tmp_path / f"pos{i}")}
            if "quantum-vulnerable" in cats:
                safe_doubleflag.append(label)

    # Precision: decoys (and vendored) must produce no findings at all.
    false_positives = []
    for i, (label, _fn, _src) in enumerate(DECOYS):
        found = _scan_dir(tmp_path / f"neg{i}")
        if found:
            false_positives.append((label, [f.detail.split(" —")[0] for f in found]))
    if _scan_dir(tmp_path / "vend"):
        false_positives.append(("vendored-not-pruned", []))

    tp = len(POSITIVES) - len(missed)
    fp = len(false_positives)
    precision = tp / (tp + fp) if (tp + fp) else 1.0

    with capsys.disabled():
        print(f"\n  pq-scan benchmark: {len(POSITIVES)} positives, {len(DECOYS) + 1} decoys")
        print(f"  recall    = {recall:.2%}  (missed: {missed or 'none'})")
        print(f"  precision = {precision:.2%}  (false positives: {false_positives or 'none'})")
        print(f"  safe-double-flags: {safe_doubleflag or 'none'}")

    assert not missed, f"recall gap — undetected positives: {missed}"
    assert not false_positives, f"precision gap — false positives: {false_positives}"
    assert not safe_doubleflag, f"PQ-safe code double-flagged as vulnerable: {safe_doubleflag}"
    assert recall == 1.0 and precision == 1.0
