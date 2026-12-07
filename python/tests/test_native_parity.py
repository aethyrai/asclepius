"""Parity: the Rust accelerator (`asclepius_core`) must return byte-identical findings to the pure-
Python `scan_crypto` path. This is a hard requirement of the project; this test is what enforces it.

Skips when the native module is not installed (the default), and CI has a dedicated job that builds
the crate so the test actually runs there. The fixture tree deliberately probes every boundary
where the two implementations could drift: the depth limit, the per-line length cap, line
separators, non-ASCII text, binary files, symlinks, skip-dirs, rule file_globs, hybrid-PQ overlap
suppression, inline suppression, comment confidence, rule-definition files, and the read-size cap.
"""

from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path

import pytest

from asclepius import engine, packs

pytest.importorskip("asclepius_core", reason="native accelerator not installed")

PQ = packs.resolve_pack("pq-readiness")


def _key(f: engine.Finding):
    return (f.location, f.category, f.detail, f.confidence, f.target, f.ecosystem, f.pack_id)


def _py(pack, roots):
    return sorted(engine._scan_crypto_py(pack, roots, "codebase"), key=_key)


def _native(pack, roots):
    spans, unsupported = engine._scan_crypto_native_spans(pack, roots, "codebase")
    if unsupported:  # same supplement `scan_crypto` applies, overlaps resolved once over both
        sub = replace(pack, crypto_rules=[r for r in pack.crypto_rules if r.id in set(unsupported)])
        spans = spans + engine._scan_crypto_py_spans(sub, roots, "codebase")
    return sorted(engine._resolve_hybrid_overlaps(spans), key=_key)


def _write(p: Path, text: str, *, binary: bytes | None = None) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    if binary is not None:
        p.write_bytes(binary)
    else:
        p.write_text(text, encoding="utf-8")


@pytest.fixture
def estate(tmp_path: Path) -> Path:
    root = tmp_path / "dist"  # a root whose own name is a skip-dir must still be scanned
    # --- ordinary source across languages, with comment / suppressed / duplicate lines
    _write(root / "app.py", (
        "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
        "key = rsa.generate_private_key(65537, 2048)\n"
        "# key = rsa.generate_private_key(65537, 2048)  (a comment -> low confidence)\n"
        "k2 = ec.generate_private_key(ec.SECP256R1())  # pq-allow: TICKET-1\n"
        "k3 = ec.generate_private_key(ec.SECP384R1())\n"
        "h = hashlib.md5(b'x')\n" * 7  # > 5 hits for one rule -> per-rule/file cap
    ))
    _write(root / "svc" / "main.go", 'import "crypto/rsa"\nimport "crypto/ecdsa"\nimport "crypto/ed25519"\n')
    _write(root / "web" / "jwt.js", 'const alg = "RS256";\nconst h = {"alg": "ES384"};\nconst x = x25519;\n')
    _write(root / "Crypto.java", 'KeyPairGenerator.getInstance("RSA");\nSignature.getInstance("SHA256withECDSA");\n')
    _write(root / "Prog.cs", "var r = RSA.Create();\nvar e = ECDsa.Create();\nvar d = DSA.Create();\n")
    # --- hybrid PQ token: the classical substring must be suppressed (span containment)
    _write(root / "tls.conf", "Curves X25519MLKEM768\nKexAlgorithms sntrup761x25519-sha512@openssh.com\n")
    _write(root / "hybrid.rs", "let g = mlkem768::keygen(); // X25519 fallback\n")
    # --- PQ-safe + classical on the same line but NOT overlapping: both reported
    _write(root / "mixed.py", "use_mldsa65() ; use_rsa = rsa.generate_private_key(3, 2048)\n")
    # --- file_globs rules: ssh keys only fire on the named files
    _write(root / ".ssh" / "authorized_keys", "ssh-rsa AAAAB3NzaC1yc2E user@host\nssh-ed25519 AAAA u@h\n")
    _write(root / ".ssh" / "id_rsa", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n")
    _write(root / "notes.txt", "ssh-rsa AAAA in a text file (glob-scoped rule must not fire here)\n")
    _write(root / "server.pub", "ssh-rsa AAAAB3 root@box\n")
    # --- rule-definition files are skipped by signature
    _write(root / "rules" / "mine.yaml",
           "crypto_indicators:\n  - id: x\n    patterns: ['rsa\\.generate_private_key']\n")
    _write(root / "rules" / "compiled.pack.sh", "PACK_ID='x' # rsa.generate_private_key\n")
    _write(root / "rules" / "pack.schema.json", '{"x": "rsa.generate_private_key"}\n')
    _write(root / "rules" / "mention.yaml", "notes: rsa.generate_private_key is mentioned, no key\n")
    # --- long lines: only-over-cap match -> file-level finding; mixed -> line-level only
    _write(root / "min.js", "x=" + "a" * 9000 + ";crypto/rsa;\n")
    _write(root / "mixed.js", "y=" + "a" * 9000 + ";crypto/rsa;\nconst d = DiffieHellman();\n")
    # exactly-at-cap and one-over-cap lines (the cap is `len(line) > _MAX_LINE`)
    pad = engine._MAX_LINE - len("crypto/rsa")
    _write(root / "cap.js", "crypto/rsa" + "b" * pad + "\n" + "crypto/rsa" + "b" * (pad + 1) + "\n")
    # multibyte: 8000 chars but > 8192 bytes; must be treated as chars, like Python
    _write(root / "wide.js", "crypto/rsa" + "é" * 8000 + "\n")
    # --- line separators: CRLF, lone CR, form feed, vertical tab, unicode LS/PS, NEL
    _write(root / "crlf.py", "a = 1\r\nk = rsa.generate_private_key(3, 2048)\r\n# rsa.generate_private_key\r\n")
    _write(root / "cr.py", "a = 1\rk = rsa.generate_private_key(3, 2048)\rz = 1\r")
    _write(root / "ff.c", "int a;\n\x0c\nRSA_generate_key();\n\x0bEC_KEY_new();\n")
    _write(root / "ls.py", "a = 1 k = rsa.generate_private_key(3, 2048) b = 2\n\x85c = ecdsa.x()\n")
    # --- non-ASCII before a match, and invalid UTF-8 bytes
    _write(root / "utf.py", "# 日本語のコメント\nnom = 'café'; k = rsa.generate_private_key(3, 2048)\n")
    _write(root / "bad.py", "", binary=b"x = 1\n\xff\xfe k = rsa.generate_private_key(3, 2048)\n")
    _write(root / "bad2.py", "", binary=b"k\xff = rsa.generate_private_key(3, 2048)\n")
    # --- binary (NUL) files are skipped; NUL after the first 64 KiB is NOT binary for either engine
    _write(root / "blob.bin", "", binary=b"crypto/rsa\x00\x01\x02")
    _write(root / "late-nul.js", "", binary=b"crypto/rsa\n" + b"a" * 70000 + b"\x00\n")
    # --- read cap: one byte over is skipped, at the cap is scanned
    _write(root / "huge.js", "", binary=b"crypto/rsa\n" + b"a" * (engine._MAX_READ_BYTES - 11) + b"\n")
    _write(root / "over.js", "", binary=b"crypto/rsa\n" + b"a" * (engine._MAX_READ_BYTES - 10) + b"\n")
    # --- empty file, empty-name-ish, dotfile, no-extension
    _write(root / "empty.py", "")
    _write(root / ".env", "JWT_ALG=RS256\n")
    _write(root / "Makefile", "gen:\n\topenssl genrsa 2048  # RSA_generate_key\n")
    # --- skip dirs at any depth (and a file NAMED like a skip dir is not skipped)
    _write(root / "node_modules" / "x" / "a.js", "crypto/rsa\n")
    _write(root / "src" / "vendor" / "b.go", 'import "crypto/rsa"\n')
    _write(root / "src" / "target", "crypto/rsa in a FILE named target\n")
    _write(root / "src" / ".git" / "c.py", "rsa.generate_private_key\n")
    # --- depth boundary: files at every depth from 1 to max+2
    d = root / "deep"
    for i in range(1, engine._CRYPTO_MAX_DEPTH + 3):
        d = d / f"l{i}"
        _write(d / f"f{i}.go", 'import "crypto/rsa"\n')
    # --- symlinks: to a file (skipped by both), to a dir (not followed), dangling
    _write(root / "real.py", "k = rsa.generate_private_key(3, 2048)\n")
    os.symlink(root / "real.py", root / "link.py")
    os.symlink(root / "svc", root / "svc-link")
    os.symlink(root / "missing.py", root / "dangling.py")
    # --- unreadable file (skipped by both; only meaningful when not root)
    unread = root / "secret.py"
    _write(unread, "k = rsa.generate_private_key(3, 2048)\n")
    unread.chmod(0)
    return root


def test_native_matches_python_on_boundary_fixture(estate: Path):
    pack = packs.load_pack(PQ)
    py = _py(pack, [str(estate)])
    nat = _native(pack, [str(estate)])
    assert py, "fixture produced no findings — the fixture is broken"
    assert nat == py, _diff(py, nat)


def test_native_matches_python_via_public_entrypoint(estate: Path, monkeypatch):
    pack = packs.load_pack(PQ)
    monkeypatch.setenv("ASCLEPIUS_NO_NATIVE", "1")
    py = sorted(engine.scan_crypto(pack, [str(estate)]), key=_key)
    monkeypatch.delenv("ASCLEPIUS_NO_NATIVE")
    nat = sorted(engine.scan_crypto(pack, [str(estate)]), key=_key)
    assert nat == py, _diff(py, nat)


def test_native_matches_python_on_multiple_and_overlapping_roots(estate: Path):
    pack = packs.load_pack(PQ)
    roots = [str(estate), str(estate / "svc"), str(estate / "nope")]  # nested + missing root
    assert _native(pack, roots) == _py(pack, roots)


def test_native_matches_python_on_community_pack_with_complex_globs(estate: Path):
    # a full fnmatch glob the Rust matcher can't express must be routed to Python, not mis-matched
    pack = packs.from_dict({"id": "globs", "name": "globs", "crypto_indicators": [
        {"id": "a", "name": "A", "status": "vulnerable", "patterns": ["ssh-rsa"], "file_globs": ["id_?sa", "*.pu[bc]"]},
        {"id": "b", "name": "B", "status": "vulnerable", "patterns": ["ssh-rsa"], "file_globs": ["*keys*"]},
        {"id": "c", "name": "C", "status": "vulnerable", "patterns": ["crypto/rsa"], "file_globs": ["*.go", "*.js"]},
        {"id": "d", "name": "D", "status": "vulnerable", "patterns": ["(?<=import )ecdsa"]},  # lookbehind: PCRE-only
    ]})
    nat = _native(pack, [str(estate)])
    py = _py(pack, [str(estate)])
    assert nat == py, _diff(py, nat)
    assert any(f.location.endswith("authorized_keys:1") for f in py)


def test_native_matches_python_on_this_repo():
    root = Path(__file__).resolve().parents[2]  # the repo checkout that holds python/tests
    pack = packs.load_pack(PQ)
    assert _native(pack, [str(root)]) == _py(pack, [str(root)])


def test_native_matches_python_on_line_anchored_and_lookaround_rules(tmp_path: Path, monkeypatch):
    # anchors / lookaround depend on LINE boundaries; a whole-file prefilter would drop these files
    monkeypatch.setattr(engine, "_MAX_LINE", 60)
    _write(tmp_path / "sshd_config", "Port 22\r\nKexAlgorithms diffie-hellman-group1-sha1\r\nCiphers x\r\n")
    _write(tmp_path / "long.conf", "x" * 80 + " KexAlgorithms\n")  # anchored match only on an over-long line
    _write(tmp_path / "none.conf", "Port 22\n")
    pack = packs.from_dict({"id": "anch", "name": "anch", "crypto_indicators": [
        {"id": "kex", "name": "KEX", "status": "vulnerable", "patterns": [r"^\s*KexAlgorithms"]},
        {"id": "sha1", "name": "SHA1", "status": "weakened", "patterns": [r"group1-sha1$"]},
        {"id": "start", "name": "START", "status": "weakened", "patterns": [r"\APort"]},
        {"id": "tail", "name": "TAIL", "status": "weakened", "patterns": [r"KexAlgorithms(?!\S)"]},
    ]})
    nat, py = _native(pack, [str(tmp_path)]), _py(pack, [str(tmp_path)])
    assert nat == py, _diff(py, nat)
    locs = {(f.detail, f.location.rsplit("/", 1)[-1]) for f in py}
    assert ("KEX", "sshd_config:2") in locs and ("SHA1", "sshd_config:2") in locs
    assert ("START", "sshd_config:1") in locs and ("START", "none.conf:1") in locs
    assert ("TAIL", "long.conf") in locs          # file-level: matched only on an over-long line
    assert ("KEX", "long.conf") not in locs       # `^` doesn't match mid-line, long or not
    assert not any(loc.startswith("none.conf") and d != "START" for d, loc in locs)


def test_hybrid_overlap_resolved_across_engines(tmp_path: Path, monkeypatch):
    # the classical rule runs in Python (a glob Rust can't express), the PQ-safe one natively: a
    # classical match INSIDE the hybrid token must still be suppressed, as in the pure-Python scan
    _write(tmp_path / "tls.go", "cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}\n")
    pack = packs.from_dict({"id": "hy", "name": "hy", "crypto_indicators": [
        {"id": "safe", "name": "HYBRID", "status": "safe", "patterns": ["X25519MLKEM768"], "file_globs": ["*.go"]},
        {"id": "ecdh", "name": "X25519", "status": "vulnerable", "patterns": ["X25519"], "file_globs": ["[a-z]*.go"]},
    ]})
    monkeypatch.delenv("ASCLEPIUS_NO_NATIVE", raising=False)
    nat = sorted(engine.scan_crypto(pack, [str(tmp_path)]), key=_key)
    assert nat == _py(pack, [str(tmp_path)])
    assert [f.detail for f in nat] == ["HYBRID"]


def _diff(py, nat) -> str:
    a, b = set(py), set(nat)
    only_py = sorted(_key(f) for f in a - b)
    only_nat = sorted(_key(f) for f in b - a)
    return f"only in python ({len(only_py)}):\n" + "\n".join(map(str, only_py[:20])) + \
        f"\nonly in native ({len(only_nat)}):\n" + "\n".join(map(str, only_nat[:20]))
