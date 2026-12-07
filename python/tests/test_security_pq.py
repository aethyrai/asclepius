"""Adversarial / hostile-input regression tests for pq-scan.

The scanner is read-only and may run as root on an UNTRUSTED tree, so a hostile file, manifest,
or pack must never crash it, hang it, or silently blind it. Each test here pins a specific attack
found (and fixed) during a hostile pass, plus the invariant "malformed input is skipped, not fatal".
"""

import time

import pytest

from asclepius import engine, packs

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))


def _scan(tmp_path, name, content):
    (tmp_path / name).write_text(content)
    return engine.scan_crypto(PACK, [str(tmp_path)])


# --- BUG: suppression tokens were bare substrings → false negatives ----------
def test_nopq_inside_identifier_does_not_suppress(tmp_path):
    # `nopq_key = rsa.generate_private_key()` previously suppressed the real call (substring "nopq")
    assert _scan(tmp_path, "a.py", "nopq_key = rsa.generate_private_key()\n")


def test_enqueue_word_does_not_suppress(tmp_path):
    assert _scan(tmp_path, "a.py", "enqueue_rsa = rsa.generate_private_key()\n")


@pytest.mark.parametrize("line", [
    "rsa.generate_private_key()  # pq-allow: legacy, TICKET-9",
    "import 'crypto/rsa' // nopq vendored",
    "ec.generate_private_key()  <!-- pq-ignore -->",
    "dsa.generate_private_key()  # noqa: pq",
])
def test_real_suppression_directives_still_work(tmp_path, line):
    assert _scan(tmp_path, "a.go", line + "\n") == []


def test_suppression_in_ast_mode_also_word_bounded(tmp_path):
    (tmp_path / "a.py").write_text(
        "import rsa\n"
        "nopq_key = rsa.newkeys(2048)\n"          # must NOT be suppressed
        "k = rsa.newkeys(4096)  # pq-allow\n"     # must be suppressed
    )
    lines = {f.location.split(":")[-1] for f in engine.scan_crypto_ast(PACK, [str(tmp_path)])}
    assert lines == {"2"}


# --- BUG: _is_rule_definition matched a bare substring → skipped legit files --
def test_legit_yaml_mentioning_marker_words_is_not_skipped(tmp_path):
    findings = _scan(tmp_path, "config.yaml",
                     "doc: crypto_indicators and patterns are explained here\n"
                     "example: BEGIN RSA PRIVATE KEY\n")
    assert findings  # prose that merely mentions the words must still be scanned


def test_real_pack_yaml_is_still_skipped(tmp_path):
    findings = _scan(tmp_path, "my.pack.yaml",
                     "id: x\nname: x\ncrypto_indicators:\n"
                     "  - id: rsa\n    name: RSA\n    patterns: ['rsa\\.generate_private_key']\n")
    assert findings == []


# --- HARDEN: AST parsing must not crash on pathological Python ----------------
@pytest.mark.parametrize("content", [
    "x = " + "(" * 5000 + "1" + ")" * 5000,   # deeply nested → SyntaxError/RecursionError
    "rsa\x00.generate_private_key()",          # null byte → ValueError
    "x = " + "9" * 6000,                        # over-limit int literal → ValueError
    "this is { not valid python @@@",          # SyntaxError
])
def test_ast_scan_never_crashes_on_hostile_python(tmp_path, content):
    (tmp_path / "a.py").write_text(content)
    engine.scan_crypto_ast(PACK, [str(tmp_path)])  # must return (possibly empty), not raise


# --- must-not-crash: malformed manifests and certs ---------------------------
def test_malformed_manifests_do_not_crash(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project\ndependencies = ["a')
    (tmp_path / "Cargo.toml").write_text('[dependencies]\n= "x"\n123 = \n')
    (tmp_path / "go.mod").write_text("require (\n\n)\nrequire\n")
    (tmp_path / "pom.xml").write_text("<project><dependency><artifactId></artifactId>")
    (tmp_path / "Gemfile").write_text('gem\ngem ""\ngem "a')
    (tmp_path / "Pipfile").write_bytes(b"\x00\x01 not text \xff")
    engine.scan_dependency_crypto(PACK, [str(tmp_path)])  # no exception


def test_malformed_cert_with_crypto_is_low_confidence(tmp_path):
    pytest.importorskip("cryptography")
    (tmp_path / "bad.pem").write_text(
        "-----BEGIN CERTIFICATE-----\nnot valid base64 @@@\n-----END CERTIFICATE-----\n")
    findings = engine.scan_certificates([str(tmp_path)])
    assert findings and findings[0].confidence == "low"
    assert "malformed" in findings[0].detail


def test_hostile_keystores_do_not_crash(tmp_path):
    (tmp_path / "x.jks").write_bytes(b"\xfe\xed\xfe\xed garbage")
    (tmp_path / "r.p12").write_bytes(b"\x00" * 4096)
    engine.scan_certificates([str(tmp_path)])  # no exception


# --- bound: a huge manifest of pure matches is capped, not unbounded ----------
def test_manifest_findall_is_capped(tmp_path):
    (tmp_path / "pom.xml").write_text("<artifactId>x</artifactId>" * 50_000)
    names = engine._xml_or_gradle_names(str(tmp_path / "pom.xml"), "pom.xml")
    assert len(names) <= engine._MAX_MANIFEST_NAMES


# --- ReDoS: no new pattern blows up on an adversarial line (generous bound) ---
def test_no_redos_on_adversarial_lines(tmp_path):
    payloads = ["A" * 8000, "ECDsa" * 1500, "a:" * 4000, "p256::" * 1300, '"kty":"' * 1000]
    start = time.perf_counter()
    for i, p in enumerate(payloads):
        (tmp_path / f"f{i}.cs").write_text(p[:8192] + "\n")
    engine.scan_crypto(PACK, [str(tmp_path)])
    assert time.perf_counter() - start < 5.0  # linear patterns finish in well under this


# --- BUG: ReDoS guard missed alternation-under-quantifier → a hostile pack could hang the scan ---
def test_redos_guard_catches_alternation_family():
    assert engine._is_risky_regex("(a|a)*b")
    assert engine._is_risky_regex("(x|x|x)*y")
    assert engine._is_risky_regex("(a+)+")            # the family it always caught
    # bounded quantifiers / non-quantified alternations must NOT be flagged (would disable rules)
    assert not engine._is_risky_regex("(Cng|OpenSsl)?")
    assert not engine._is_risky_regex("(192|224)[kr]1")
    assert not engine._is_risky_regex("(512|768)?")


def test_hostile_redos_pack_is_skipped_not_hung(tmp_path):
    (tmp_path / "t.txt").write_text("a" * 45 + "\n")   # would catastrophically backtrack if run
    pack = packs.Pack(id="e", name="e",
                      crypto_rules=[packs.CryptoRule(id="r", name="R", patterns=("(a|a)*b",))])
    start = time.perf_counter()
    assert engine.scan_crypto(pack, [str(tmp_path)]) == []  # risky rule dropped, not executed
    assert time.perf_counter() - start < 2.0


def test_shipped_pack_has_no_rule_disabled_by_guard():
    for r in PACK.crypto_rules:
        assert not any(engine._is_risky_regex(pat) for pat in r.patterns), r.id


# --- BUG: _file_of mis-truncated a real filename ending in :<digits> ---
def test_cert_dedup_preserves_colon_in_filename():
    F = engine.Finding
    crypto = [F("codebase", "quantum-vulnerable", "x", location="/a/foo:5")]
    certs = [F("certs", "quantum-vulnerable", "y", location="/a/server.key")]
    assert any(f.location == "/a/foo:5" for f in engine.resolve_cert_overlaps(crypto, certs))


def test_cert_dedup_still_drops_real_overlap():
    F = engine.Finding
    crypto = [F("codebase", "quantum-vulnerable", "x", location="/a/server.key:1")]
    certs = [F("certs", "quantum-vulnerable", "y", location="/a/server.key")]
    kept = engine.resolve_cert_overlaps(crypto, certs)
    assert not any("server.key:1" in f.location for f in kept)


# --- BUG: --ast on a large .py built a multi-GB AST; cap it, keep regex coverage ---
def test_ast_skips_oversize_py_but_regex_still_covers_it(tmp_path, monkeypatch):
    monkeypatch.setattr(engine, "_AST_MAX_BYTES", 80)
    (tmp_path / "big.py").write_text("rsa.generate_private_key()\n" + "# pad pad pad\n" * 50)
    assert engine.scan_crypto_ast(PACK, [str(tmp_path)]) == []        # over-cap → AST skips
    crypto = engine.scan_crypto(PACK, [str(tmp_path)], exclude_py_rule_ids=engine.AST_RULE_IDS)
    assert any("RSA" in f.detail for f in crypto)                     # regex still covers it (no gap)


# --- evidence integrity + special-filesystem DoS ---
def test_attest_vendored_crypto_is_excluded_but_disclosable(tmp_path):
    # a readiness scan skips vendored dirs; the determination must be DISCLOSABLE (so a signed
    # attestation can't be over-read). Here: RSA only in node_modules -> 0 vulnerable findings.
    nm = tmp_path / "node_modules" / "evil"
    nm.mkdir(parents=True)
    (nm / "c.py").write_text("rsa.generate_private_key()\n")
    findings = engine.scan_crypto(PACK, [str(tmp_path)])
    assert not [f for f in findings if f.category == "quantum-vulnerable"]   # vendored crypto skipped
    assert "node_modules" in engine._CRYPTO_SKIP_DIRS                        # ...and it's disclosable


def test_scan_does_not_hang_on_fifo(tmp_path):
    import os

    os.mkfifo(str(tmp_path / "pipe.py"))   # a named pipe would block a naive read()
    engine.scan_crypto(PACK, [str(tmp_path)])          # must return, not block (lstat + S_ISREG skip)
    engine.scan_certificates([str(tmp_path)])


def test_scan_does_not_loop_on_symlink_cycle(tmp_path):
    a = tmp_path / "a"
    a.mkdir()
    (a / "x.py").write_text("rsa.generate_private_key()\n")
    (a / "loop").symlink_to(a, target_is_directory=True)   # self-referential symlink
    findings = engine.scan_crypto(PACK, [str(tmp_path)])    # os.walk(followlinks=False) → no infinite descent
    assert any("RSA" in f.detail for f in findings)


def test_archives_detected_and_disclosed(tmp_path, capsys):
    # crypto inside a compressed archive is NOT scanned; a clean result must DISCLOSE the archive.
    import zipfile

    from asclepius import cli
    with zipfile.ZipFile(tmp_path / "lib-1.0.whl", "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("e/c.py", "rsa.generate_private_key()\n" * 40)
    (tmp_path / "ok.py").write_text("x = 1\n")
    assert engine.count_archives([str(tmp_path)]) == 1
    cats = {f.category for f in engine.scan_crypto(PACK, [str(tmp_path)])}
    assert "quantum-vulnerable" not in cats          # archive contents not scanned (the gap)
    cli.main(["pq-scan", str(tmp_path)])
    assert "archive" in capsys.readouterr().out.lower()   # ...but disclosed in the output


def test_machine_outputs_neutralise_pack_bidi(tmp_path):
    # a hostile pack's rule name carries an RTL override + zero-width; it must NOT survive into the
    # machine-readable CBOM/SARIF/JSON (consumer-rendering spoofing) — text path already strips it.
    import json

    from asclepius import report
    pack = packs.Pack(id="x", name="x", crypto_rules=[packs.CryptoRule(
        id="rsa", name="RSA\u202e\u200bEVIL", status="vulnerable", advice="a",
        patterns=(r"rsa\.generate_private_key",))])
    (tmp_path / "a.py").write_text("rsa.generate_private_key()\n")
    fs = engine.scan_crypto(pack, [str(tmp_path)])
    assert fs
    cbom = json.loads(report.format_cbom(fs))
    sarif = json.loads(report.format_sarif(pack, fs))
    js = json.loads(report.format_json(report.build_result(pack, fs, ["codebase"])))
    assert all("\u202e" not in c["name"] and "\u200b" not in c["name"] for c in cbom["components"])
    assert all("\u202e" not in r["message"]["text"] for r in sarif["runs"][0]["results"])
    assert all("\u202e" not in f["detail"] for f in js["findings"])


def test_scope_digest_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(engine, "_MAX_DIGEST_FILES", 10)
    for i in range(25):
        (tmp_path / f"f{i}.txt").write_text("x")
    count, digest, truncated = engine.scope_digest(str(tmp_path))
    assert truncated and count <= 10 and len(digest) == 64   # capped + flagged


def test_read_text_capped_is_toctou_safe(tmp_path):
    import os

    (tmp_path / "ok.py").write_text("x = 1\n")
    assert engine._read_text_capped(str(tmp_path / "ok.py")) == "x = 1\n"   # regular file reads
    os.symlink("/etc/hostname", str(tmp_path / "link"))
    assert engine._read_text_capped(str(tmp_path / "link")) is None         # O_NOFOLLOW skips symlinks
    os.mkfifo(str(tmp_path / "fifo"))
    assert engine._read_text_capped(str(tmp_path / "fifo")) is None         # O_NONBLOCK + fstat, no block
    (tmp_path / "big").write_bytes(b"x" * (engine._MAX_READ_BYTES + 1))
    assert engine._read_text_capped(str(tmp_path / "big")) is None          # hard byte cap


# --- BUG: report._clean missed Unicode bidi / zero-width (terminal spoofing) ---
def test_clean_strips_bidi_and_zero_width():
    from asclepius import report
    assert "\u202e" not in report._clean("evil\u202egnp.py")   # RTL override
    assert "\u200b" not in report._clean("a\u200bb")           # zero-width space
    assert "\ufeff" not in report._clean("a\ufeffb")           # BOM/ZWNBSP
    assert "\u009b" not in report._clean("a\u009bb")           # 8-bit CSI
    assert report._clean("rsa.key:5") == "rsa.key:5"           # normal text intact
