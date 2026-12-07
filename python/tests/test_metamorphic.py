"""Metamorphic / property tests for the crypto scanner.

Invariants that should hold for ANY input — they catch logic bugs a fuzzer (which only checks for
crashes) won't: e.g. an output that silently drops a finding when input grows, or that depends on
file order. Each relation is checked over a spread of real crypto snippets.
"""

import random

from asclepius import engine, packs

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))

SNIPPETS = [
    "rsa.generate_private_key(key_size=2048)",
    "ec.generate_private_key()",
    'KeyPairGenerator.getInstance("RSA")',
    "ed25519.Ed25519PrivateKey.generate()",
    "dsa.generate_private_key()",
    "import hashlib; hashlib.md5(b'x')",
    "cipher = 'DES'",
    "kem = ML-KEM-768",            # PQ-safe
    'jwt.encode(p, k, algorithm="RS256")',
    "x = 1  # not crypto",
]


def _cats(d):
    return {f.category for f in engine.scan_crypto(PACK, [str(d)])}


def _write(d, name, text):
    (d / name).write_text(text)


# --- determinism / idempotence ----------------------------------------------
def test_scan_is_idempotent(tmp_path):
    for i, s in enumerate(SNIPPETS):
        _write(tmp_path, f"f{i}.py", s + "\n")
    a = [(f.category, f.location, f.detail) for f in engine.scan_crypto(PACK, [str(tmp_path)])]
    b = [(f.category, f.location, f.detail) for f in engine.scan_crypto(PACK, [str(tmp_path)])]
    assert a == b


# --- monotonicity: adding a crypto file never removes a category ------------
def test_adding_crypto_never_removes_findings(tmp_path):
    base = tmp_path / "base"
    base.mkdir()
    _write(base, "a.py", "x = 1\n")
    before = _cats(base)
    for i, s in enumerate(SNIPPETS):
        _write(base, f"add{i}.py", s + "\n")
        after = _cats(base)
        assert before <= after, (s, before - after)   # categories only grow
        before = after


# --- concatenation: findings(a+b) ⊇ findings(a) ∪ findings(b) (by category) --
def test_concat_is_category_superset(tmp_path):
    for trial in range(40):
        random.seed(trial)
        a_txt = "\n".join(random.sample(SNIPPETS, 3)) + "\n"
        b_txt = "\n".join(random.sample(SNIPPETS, 3)) + "\n"
        da = tmp_path / f"a{trial}"; da.mkdir(); _write(da, "f.py", a_txt)
        db = tmp_path / f"b{trial}"; db.mkdir(); _write(db, "f.py", b_txt)
        dc = tmp_path / f"c{trial}"; dc.mkdir(); _write(dc, "f.py", a_txt + b_txt)
        assert _cats(da) | _cats(db) <= _cats(dc), trial


# --- rename invariance (for rules that aren't file-name-gated) --------------
def test_rename_preserves_categories(tmp_path):
    text = "rsa.generate_private_key()\nec.generate_private_key()\nimport hashlib\nhashlib.sha1(b'x')\n"
    d1 = tmp_path / "one"; d1.mkdir(); _write(d1, "alpha.py", text)
    d2 = tmp_path / "two"; d2.mkdir(); _write(d2, "zeta_renamed.py", text)
    assert _cats(d1) == _cats(d2)


# --- whitespace / indentation invariance ------------------------------------
def test_leading_whitespace_invariant(tmp_path):
    for i, s in enumerate(SNIPPETS):
        plain = tmp_path / f"p{i}"; plain.mkdir(); _write(plain, "f.py", s + "\n")
        indented = tmp_path / f"q{i}"; indented.mkdir(); _write(indented, "f.py", "        " + s + "\n")
        # indentation must not change WHAT is detected (only a comment marker would lower confidence)
        assert _cats(plain) == _cats(indented), s


# --- case-insensitive matching is a declared property -----------------------
def test_matching_is_case_insensitive(tmp_path):
    lower = tmp_path / "l"; lower.mkdir(); _write(lower, "f.go", 'import "crypto/rsa"\n')
    upper = tmp_path / "u"; upper.mkdir(); _write(upper, "f.go", 'import "CRYPTO/RSA"\n')
    assert _cats(lower) == _cats(upper) == {"quantum-vulnerable"}


# --- AST mode: a comment is semantically invisible --------------------------
def test_ast_comment_immunity_property(tmp_path):
    for i, s in enumerate(("rsa.generate_private_key()", "ec.generate_private_key()")):
        code = tmp_path / f"c{i}"; code.mkdir(); _write(code, "f.py", s + "\n")
        commented = tmp_path / f"k{i}"; commented.mkdir(); _write(commented, "f.py", "# " + s + "\n")
        assert engine.scan_crypto_ast(PACK, [str(code)])           # live call detected
        assert engine.scan_crypto_ast(PACK, [str(commented)]) == []  # comment invisible


# --- suppression removes exactly the suppressed finding ----------------------
def test_suppression_removes_one_finding(tmp_path):
    d1 = tmp_path / "a"; d1.mkdir()
    _write(d1, "f.py", "rsa.generate_private_key()\nec.generate_private_key()\n")
    d2 = tmp_path / "b"; d2.mkdir()
    _write(d2, "f.py", "rsa.generate_private_key()  # pq-allow\nec.generate_private_key()\n")
    n1 = len(engine.scan_crypto(PACK, [str(d1)]))
    n2 = len(engine.scan_crypto(PACK, [str(d2)]))
    assert n2 == n1 - 1   # exactly the suppressed line is gone, nothing else
