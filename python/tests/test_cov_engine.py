"""Branch/edge coverage for `asclepius.engine`: the native-accelerator dispatch (via a fake core, so
it runs where `asclepius_core` is absent), line numbering, error paths (OSError, symlinks, FIFOs,
oversize files), bounded walks, and the dependency-manifest parsers' caps.

Every test that needs the pure-Python crypto path pins `engine._native_core = None`, so the suite
behaves identically whether or not the real native module is installed."""

from __future__ import annotations

import builtins
import hashlib
import json
import os
from pathlib import Path

import pytest

from asclepius import engine
from asclepius.packs import CryptoDependency, CryptoRule, Pack


def _pack(**kw) -> Pack:
    return Pack(id="t", name="t", **kw)


def _rule(rid: str, *patterns: str, status: str = "vulnerable", globs: tuple[str, ...] = (),
          advice: str = "") -> CryptoRule:
    return CryptoRule(id=rid, name=rid.upper(), patterns=patterns, status=status, advice=advice,
                      file_globs=globs)


@pytest.fixture
def pure_python(monkeypatch):
    monkeypatch.setattr(engine, "_native_core", None)


# ---------------------------------------------------------------------------
# Native accelerator dispatch (fake core)
# ---------------------------------------------------------------------------
class FakeCore:
    def __init__(self, records=(), unsupported=(), exc: Exception | None = None):
        self.records = list(records)
        self.unsupported = list(unsupported)
        self.exc = exc
        self.calls: list[dict] = []

    def scan(self, roots, rules, skip_dirs, max_depth, max_line, max_hits, max_read):
        self.calls.append(dict(roots=roots, rules=rules, skip_dirs=skip_dirs, max_depth=max_depth,
                               max_line=max_line, max_hits=max_hits, max_read=max_read))
        if self.exc is not None:
            raise self.exc
        return list(self.records), list(self.unsupported)


def test_native_raises_when_core_absent(monkeypatch, tmp_path):
    monkeypatch.setattr(engine, "_native_core", None)
    assert engine.native_available() is False
    with pytest.raises(RuntimeError, match="not installed"):
        engine.scan_crypto_native(_pack(crypto_rules=[_rule("r", "rsa")]), [str(tmp_path)])


def test_native_rule_routing_and_arguments(monkeypatch, tmp_path):
    fake = FakeCore(unsupported=["pcre-only"])
    monkeypatch.setattr(engine, "_native_core", fake)
    assert engine.native_available() is True
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    rules = [
        _rule("risky", "(a|a)*b"),                                   # ReDoS-prone: dropped entirely
        _rule("exact", "rsa", globs=("sshd_config",), advice="migrate"),  # exact name: native
        _rule("suffix", "ecdsa", status="weakened", globs=("*.go",)),     # leading *suffix: native
        _rule("safe", "mlkem", status="safe"),                        # no globs: native
        _rule("odd-status", "foo", status="bogus"),                   # unknown status -> weakened
        _rule("two-star", "x", globs=("*ssh*config*",)),              # not expressible -> Python
        _rule("qmark", "y", globs=("a?.py",)),                        # `?` -> Python
        _rule("klass", "z", globs=("[ab].py",)),                      # `[...]` -> Python
        _rule("mid-star", "w", globs=("foo*.py",)),                   # `*` not first -> Python
        _rule("mixed", "v", globs=("*.go", "t?.go")),                 # ANY bad glob -> Python
    ]
    findings, unsupported = engine.scan_crypto_native(
        _pack(crypto_rules=rules), [str(link), str(tmp_path / "missing"), str(tmp_path / "f")], "tgt")
    assert findings == []
    # Rust-reported unsupported first, then the glob-routed ones, in rule order; risky is in neither.
    assert unsupported == ["pcre-only", "two-star", "qmark", "klass", "mid-star", "mixed"]
    (call,) = fake.calls
    assert [r[0] for r in call["rules"]] == ["exact", "suffix", "safe", "odd-status"]
    assert call["rules"][0] == ("exact", "quantum-vulnerable", "EXACT — migrate", "(?:rsa)", ["sshd_config"])
    assert call["rules"][1][1] == "quantum-weakened"
    assert call["rules"][2][1] == "quantum-safe"
    assert call["rules"][3][1] == "quantum-weakened"
    # only existing directories are passed, and symlinked roots are resolved (matches Python's walk)
    assert call["roots"] == [str(real.resolve())]
    assert call["skip_dirs"] == sorted(engine._CRYPTO_SKIP_DIRS)
    assert (call["max_depth"], call["max_line"], call["max_hits"], call["max_read"]) == (
        engine._CRYPTO_MAX_DEPTH, engine._MAX_LINE, engine._MAX_CRYPTO_HITS_PER_RULE_FILE,
        engine._MAX_READ_BYTES)


def test_native_thresholds_follow_monkeypatching(monkeypatch, tmp_path):
    fake = FakeCore()
    monkeypatch.setattr(engine, "_native_core", fake)
    monkeypatch.setattr(engine, "_MAX_CRYPTO_HITS_PER_RULE_FILE", 2)
    monkeypatch.setattr(engine, "_MAX_LINE", 10)
    engine.scan_crypto_native(_pack(crypto_rules=[_rule("r", "rsa")]), [str(tmp_path)])
    assert fake.calls[0]["max_hits"] == 2 and fake.calls[0]["max_line"] == 10


def test_native_dedups_overlapping_roots_and_sorts(monkeypatch, tmp_path):
    recs = [
        ("r", "quantum-vulnerable", "RSA", "/z/b.py:3", 0, 3, "high"),
        ("r", "quantum-vulnerable", "RSA", "/a/a.py:9", 0, 3, "high"),
        ("r", "quantum-vulnerable", "RSA", "/a/a.py:9", 0, 3, "low"),   # same (rule, loc) from 2nd root
        ("e", "quantum-vulnerable", "ECC", "/a/a.py:9", 5, 8, "high"),  # other rule, same loc: kept
        ("r", "quantum-vulnerable", "RSA", "/a/a.py:10", 0, 3, "high"),
        ("r", "quantum-vulnerable", "RSA", "/a/c.py", -1, -1, "high"),  # file-level record
    ]
    monkeypatch.setattr(engine, "_native_core", FakeCore(records=recs))
    findings, unsupported = engine.scan_crypto_native(_pack(), [str(tmp_path)], "tgt")
    assert unsupported == []
    assert [(f.location, f.detail, f.confidence) for f in findings] == [
        ("/a/a.py:10", "RSA", "high"),
        ("/a/a.py:9", "ECC", "high"),
        ("/a/a.py:9", "RSA", "high"),   # the FIRST record for a duplicate wins
        ("/a/c.py", "RSA", "high"),
        ("/z/b.py:3", "RSA", "high"),
    ]
    assert all(f.target == "tgt" for f in findings)
    # deterministic regardless of the parallel walk's record order
    monkeypatch.setattr(engine, "_native_core", FakeCore(records=list(reversed(recs))))
    again, _ = engine.scan_crypto_native(_pack(), [str(tmp_path)], "tgt")
    assert [(f.location, f.detail) for f in again] == [(f.location, f.detail) for f in findings]


def test_native_applies_hybrid_overlap_resolution(monkeypatch, tmp_path):
    recs = [
        ("x25519", "quantum-vulnerable", "X25519", "/a/tls.go:1", 10, 16, "high"),  # inside the hybrid
        ("x25519", "quantum-vulnerable", "X25519", "/a/tls.go:2", 0, 6, "high"),    # standalone
        ("hyb", "quantum-safe", "Hybrid", "/a/tls.go:1", 10, 24, "high"),
    ]
    monkeypatch.setattr(engine, "_native_core", FakeCore(records=recs))
    findings, _ = engine.scan_crypto_native(_pack(), [str(tmp_path)])
    assert sorted((f.location, f.category) for f in findings) == [
        ("/a/tls.go:1", "quantum-safe"), ("/a/tls.go:2", "quantum-vulnerable")]


def test_scan_crypto_prefers_native_and_supplements_unsupported(monkeypatch, tmp_path):
    (tmp_path / "a.py").write_text("x = md5(1)\n")
    root = str(tmp_path.resolve())
    native_rec = ("rsa", "quantum-vulnerable", "RSA", f"{root}/n.py:1", 0, 3, "high")
    fake = FakeCore(records=[native_rec], unsupported=["md5"])
    monkeypatch.setattr(engine, "_native_core", fake)
    monkeypatch.delenv("ASCLEPIUS_NO_NATIVE", raising=False)
    pack = _pack(crypto_rules=[_rule("rsa", "rsa"), _rule("md5", r"md5\(", status="weakened")])
    out = engine.scan_crypto(pack, [str(tmp_path)], "tgt")
    assert len(fake.calls) == 1
    assert [(f.location, f.detail) for f in out] == [
        (f"{root}/n.py:1", "RSA"),     # from the (fake) native core
        (f"{root}/a.py:1", "MD5"),     # the unsupported rule, run in pure Python
    ]


def test_scan_crypto_native_without_unsupported_returns_native_only(monkeypatch, tmp_path):
    (tmp_path / "a.py").write_text("rsa\n")  # Python would find this; the fake says nothing
    monkeypatch.setattr(engine, "_native_core", FakeCore())
    monkeypatch.delenv("ASCLEPIUS_NO_NATIVE", raising=False)
    assert engine.scan_crypto(_pack(crypto_rules=[_rule("rsa", "rsa")]), [str(tmp_path)]) == []


def test_scan_crypto_native_fault_degrades_to_python(monkeypatch, tmp_path):
    (tmp_path / "a.py").write_text("k = rsa\n")
    pack = _pack(crypto_rules=[_rule("rsa", "rsa")])
    fake = FakeCore(exc=ValueError("boom"))
    monkeypatch.setattr(engine, "_native_core", fake)
    monkeypatch.delenv("ASCLEPIUS_NO_NATIVE", raising=False)
    out = engine.scan_crypto(pack, [str(tmp_path)])
    assert fake.calls and [f.location for f in out] == [f"{tmp_path.resolve()}/a.py:1"]


@pytest.mark.parametrize("mode", ["env", "ast"])
def test_scan_crypto_bypasses_native(monkeypatch, tmp_path, mode):
    (tmp_path / "a.go").write_text("k = rsa\n")
    fake = FakeCore()
    monkeypatch.setattr(engine, "_native_core", fake)
    kwargs = {}
    if mode == "env":
        monkeypatch.setenv("ASCLEPIUS_NO_NATIVE", "1")
    else:
        monkeypatch.delenv("ASCLEPIUS_NO_NATIVE", raising=False)
        kwargs["exclude_py_rule_ids"] = frozenset({"rsa"})
    out = engine.scan_crypto(_pack(crypto_rules=[_rule("rsa", "rsa")]), [str(tmp_path)], **kwargs)
    assert fake.calls == []
    assert len(out) == 1  # .go is not AST-owned, so the regex still reports it


# ---------------------------------------------------------------------------
# Pure-Python crypto scan
# ---------------------------------------------------------------------------
def test_split_lines_only_breaks_on_newline():
    text = "a\fb\n\x0bc\r\nd e\x85f\x1cg\nlast"
    assert engine._split_lines(text) == ["a\fb", "\x0bc", "d e\x85f\x1cg", "last"]
    assert len(text.splitlines()) > 4  # the stdlib splitter WOULD have shifted the numbering


def test_exotic_separators_do_not_shift_line_numbers(pure_python, tmp_path):
    src = ("/* legacy C */\n"
           "\f\n"                              # form feed page break, common in old C
           "int a;\x0b int b;\n"
           "char *s = \"x y\x85z\x1c\";\n"
           "\x1d\x1e\n"
           "RSA_generate_key_ex(k);\n")        # line 6 as any editor counts it
    (tmp_path / "legacy.c").write_text(src, encoding="utf-8")
    out = engine.scan_crypto(_pack(crypto_rules=[_rule("rsa", "RSA_generate_key")]), [str(tmp_path)])
    assert [f.location for f in out] == [f"{tmp_path.resolve()}/legacy.c:6"]


def test_crlf_lines_are_numbered_and_stripped(pure_python, monkeypatch, tmp_path):
    (tmp_path / "w.py").write_bytes(b"# windows file\r\nh = md5()\r\nother\r\n")
    # "h = md5()" is exactly 9 chars: if the trailing \r were kept the line would exceed the cap
    # and the hit would degrade to a file-level (line-less) finding.
    monkeypatch.setattr(engine, "_MAX_LINE", 9)
    out = engine.scan_crypto(_pack(crypto_rules=[_rule("md5", r"md5\(\)")]), [str(tmp_path)])
    assert [f.location for f in out] == [f"{tmp_path.resolve()}/w.py:2"]


def test_overlapping_roots_respect_per_file_hit_cap(pure_python, tmp_path):
    """Regression: a file reached through two overlapping roots (`/a` and `/a/sub`) was reported
    with up to 2x the per-rule/file cap — the second visit skipped the already-seen lines without
    counting them, then kept going. The native path (and the cap's contract) give exactly 5."""
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "a.py").write_text("h = md5(x)\n" * 12)
    pack = _pack(crypto_rules=[_rule("md5", r"md5\(", status="weakened")])
    out = engine.scan_crypto(pack, [str(tmp_path), str(sub)])
    assert [f.location.rsplit(":", 1)[1] for f in out] == ["1", "2", "3", "4", "5"]
    # a single root gives the same answer
    assert out == engine.scan_crypto(pack, [str(tmp_path)])


def test_crypto_py_skips_nondir_roots_and_prunes_depth(pure_python, monkeypatch, tmp_path):
    monkeypatch.setattr(engine, "_CRYPTO_MAX_DEPTH", 1)
    (tmp_path / "top.py").write_text("rsa\n")
    deep = tmp_path / "a" / "b"
    deep.mkdir(parents=True)
    (tmp_path / "a" / "mid.py").write_text("rsa\n")
    (deep / "deep.py").write_text("rsa\n")
    out = engine.scan_crypto(_pack(crypto_rules=[_rule("rsa", "rsa")]),
                             [str(tmp_path), str(tmp_path / "top.py"), str(tmp_path / "nope")])
    assert sorted(Path(f.location.rsplit(":", 1)[0]).name for f in out) == ["mid.py", "top.py"]


def test_crypto_py_prefilter_compile_failure_still_scans(pure_python, tmp_path):
    # each rule compiles alone, but the combined prefilter redefines group `g` -> re.error; the
    # scan must fall back to per-rule matching rather than crash or silently skip everything.
    (tmp_path / "a.py").write_text("alpha\nbeta\n")
    pack = _pack(crypto_rules=[_rule("a", "(?P<g>alpha)"), _rule("b", "(?P<g>beta)")])
    out = engine.scan_crypto(pack, [str(tmp_path)])
    assert sorted(f.detail for f in out) == ["A", "B"]


def test_crypto_py_no_usable_rules(pure_python, tmp_path):
    (tmp_path / "a.py").write_text("aaaa\n")
    pack = _pack(crypto_rules=[_rule("risky", "(a+)+$"), _rule("bad", "(unclosed")])
    assert engine.scan_crypto(pack, [str(tmp_path)]) == []


# ---------------------------------------------------------------------------
# Low-level helpers
# ---------------------------------------------------------------------------
def test_finding_relevance_config_ext():
    assert engine.finding_relevance("config/app.yaml:3") == "config"
    assert engine.finding_relevance("deploy/app.yaml:3") == "infra"   # a deployment manifest is live use
    assert engine.finding_relevance("svc/server.ini") == "config"


def test_walk_bounded_depth_and_vcs_dirs(tmp_path):
    (tmp_path / "a" / "b" / "c").mkdir(parents=True)
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / ".git").mkdir()
    seen = {os.path.relpath(d, tmp_path.resolve()) for d, _, _ in engine._walk_bounded(tmp_path, 1)}
    assert seen == {".", "a", "node_modules"}   # depth-bounded, VCS dir pruned


def test_read_text_capped_refuses_growth_after_fstat(monkeypatch, tmp_path):
    p = tmp_path / "grow.txt"
    p.write_bytes(b"y" * 100)
    monkeypatch.setattr(engine, "_MAX_READ_BYTES", 10)
    real_fstat = os.fstat

    def small_fstat(fd):
        st = real_fstat(fd)
        fields = list(st[:10])
        fields[6] = 5  # pretend the file was 5 bytes when checked (then "grew")
        return os.stat_result(fields)

    monkeypatch.setattr(engine.os, "fstat", small_fstat)
    assert engine._read_text_capped(str(p)) is None


def test_read_text_capped_read_error(monkeypatch, tmp_path):
    p = tmp_path / "a.txt"
    p.write_text("hello")
    closed: list[int] = []
    real_close = os.close

    def bad_read(fd, n):
        raise OSError(5, "EIO")

    def track_close(fd):
        closed.append(fd)
        real_close(fd)

    monkeypatch.setattr(engine.os, "read", bad_read)
    monkeypatch.setattr(engine.os, "close", track_close)
    assert engine._read_text_capped(str(p)) is None
    assert len(closed) == 1  # the fd is still released on the error path


def test_read_text_capped_special_files(tmp_path):
    os.mkfifo(tmp_path / "fifo")
    (tmp_path / "real.txt").write_text("ok")
    (tmp_path / "link.txt").symlink_to(tmp_path / "real.txt")
    assert engine._read_text_capped(str(tmp_path / "fifo")) is None      # never blocks
    assert engine._read_text_capped(str(tmp_path / "link.txt")) is None  # O_NOFOLLOW
    assert engine._read_text_capped(str(tmp_path)) is None               # a directory
    assert engine._read_text_capped(str(tmp_path / "real.txt")) == "ok"


def test_sha256_unreadable(tmp_path):
    assert engine._sha256(str(tmp_path / "missing")) is None


# ---------------------------------------------------------------------------
# Archives / scope digest
# ---------------------------------------------------------------------------
def test_count_archives_file_root_missing_root_and_cap(monkeypatch, tmp_path):
    whl = tmp_path / "x.whl"
    whl.write_bytes(b"")
    assert engine.count_archives([str(whl), str(tmp_path / "missing")]) == 1
    tree = tmp_path / "tree"
    for d in ("a", "b"):
        (tree / d).mkdir(parents=True)
        for i in range(3):
            (tree / d / f"{i}.zip").write_bytes(b"")
    assert engine.count_archives([str(tree)]) == 6
    monkeypatch.setattr(engine, "_MAX_DIGEST_FILES", 2)
    assert engine.count_archives([str(tree)]) == 3  # bailed out after the first directory


def test_scope_digest_file_root(tmp_path):
    f = tmp_path / "one.txt"
    f.write_bytes(b"abc")
    d = hashlib.sha256(b"abc").hexdigest()
    expected = hashlib.sha256(b"one.txt\0" + d.encode() + b"\n").hexdigest()
    assert engine.scope_digest(str(f)) == (1, expected, False)
    assert engine.scope_digest(str(tmp_path / "missing")) == (0, hashlib.sha256().hexdigest(), False)


def test_scope_digest_skips_special_oversize_and_errors(monkeypatch, tmp_path):
    (tmp_path / "keep.txt").write_bytes(b"k")
    (tmp_path / "big.bin").write_bytes(b"b" * 64)
    (tmp_path / "link").symlink_to(tmp_path / "keep.txt")
    os.mkfifo(tmp_path / "fifo")
    (tmp_path / "vanish.txt").write_bytes(b"v")
    monkeypatch.setattr(engine, "_MAX_READ_BYTES", 10)
    real_lstat = os.lstat

    def lstat(p, *a, **kw):
        if str(p).endswith("vanish.txt"):
            raise FileNotFoundError(p)
        return real_lstat(p, *a, **kw)

    monkeypatch.setattr(engine.os, "lstat", lstat)
    count, _digest, truncated = engine.scope_digest(str(tmp_path))
    assert (count, truncated) == (1, False)  # only keep.txt


# ---------------------------------------------------------------------------
# Certificates
# ---------------------------------------------------------------------------
PEM_RSA_HEADER = b"-----BEGIN RSA PRIVATE KEY-----\nnot really base64\n-----END RSA PRIVATE KEY-----\n"


def _block_cryptography(monkeypatch):
    real_import = builtins.__import__

    def fake_import(name, *a, **kw):
        if name == "cryptography" or name.startswith("cryptography."):
            raise ImportError(f"blocked {name}")
        return real_import(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", fake_import)


def test_certs_without_cryptography_extra(monkeypatch, tmp_path):
    (tmp_path / "id.key").write_bytes(PEM_RSA_HEADER)
    _block_cryptography(monkeypatch)
    out = engine.scan_certificates([str(tmp_path / "missing"), str(tmp_path)])
    assert [(f.category, f.detail, f.confidence) for f in out] == [
        ("quantum-vulnerable", "RSA key/cert material (install the [certs] extra for key-size detail)",
         "high")]


def test_analyze_cert_import_failure_falls_back_to_header(monkeypatch):
    _block_cryptography(monkeypatch)
    f = engine._analyze_cert(PEM_RSA_HEADER, "/x/id.key", True, "c")
    assert f is not None and f.confidence == "low" and "unparsed/malformed" in f.detail


def test_certs_read_error_is_skipped(monkeypatch, tmp_path):
    (tmp_path / "a.pem").write_bytes(PEM_RSA_HEADER)
    real = Path.read_bytes

    def read_bytes(self):
        if self.name == "a.pem":
            raise PermissionError("denied")
        return real(self)

    monkeypatch.setattr(engine.Path, "read_bytes", read_bytes)
    assert engine.scan_certificates([str(tmp_path)]) == []


def test_classify_ed25519_and_dsa_keys():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import dsa, ed25519

    assert engine._classify_public_key(ed25519.Ed25519PrivateKey.generate().public_key()) == (
        "Ed25519", "vulnerable")
    small = dsa.generate_private_key(key_size=1024).public_key()
    assert engine._classify_public_key(small) == ("DSA-1024", "undersized")
    assert engine._classify_public_key(object()) is None


class _Oid:
    def __init__(self, name):
        self._name = name


class _FakeCert:
    def __init__(self, sig_name):
        self.signature_algorithm_oid = _Oid(sig_name)
        # no not_valid_after(_utc): _cert_extra must tolerate the missing attribute


class _BrokenCert:
    @property
    def signature_algorithm_oid(self):
        raise ValueError("unparseable OID")


def test_finding_for_key_unknown_subject_key():
    """Regression: `_sig_alg_classical` substring-matched "dsa" inside "ML-DSA-65", so a cert
    signed with post-quantum ML-DSA was reported as classically signed (quantum-vulnerable)."""
    pytest.importorskip("cryptography")
    f = engine._finding_for_key(object(), _FakeCert("sha256WithRSAEncryption"), "X.509 certificate",
                                "/c.pem", "c")
    assert f is not None and f.category == "quantum-vulnerable"
    assert f.detail == "X.509 certificate with PQ/unknown subject key but signed with sha256WithRSAEncryption"
    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    pq_key = mldsa.MLDSA65PrivateKey.generate().public_key()
    for pq in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "id-slh-dsa-sha2-128s", "SLH-DSA-SHAKE-256f"):
        assert engine._sig_alg_classical(_FakeCert(pq)) == ""
        safe = engine._finding_for_key(pq_key, _FakeCert(pq), "X.509", "/c.pem", "c")
        assert safe is not None and safe.category == "quantum-safe" and "ML-DSA-65" in safe.detail
        # fail closed: a subject key of no known class is not post-quantum, even under a PQ signature
        unknown = engine._finding_for_key(object(), _FakeCert(pq), "X.509", "/c.pem", "c")
        assert unknown is not None and unknown.confidence == "low" and "unknown key type" in unknown.detail
    assert engine._sig_alg_classical(_FakeCert("dsa-with-sha256")) == "dsa-with-sha256"
    assert engine._finding_for_key(pq_key, None, "key", "/c.pem", "c").category == "quantum-safe"
    f = engine._finding_for_key(object(), None, "key", "/c.pem", "c")
    assert f is not None and f.confidence == "low" and f.category == "quantum-vulnerable"


def test_sig_alg_and_cert_extra_tolerate_broken_certs():
    assert engine._sig_alg_classical(_BrokenCert()) == ""
    assert engine._cert_extra(_FakeCert("ecdsa-with-SHA256")) == "; signed with ecdsa-with-SHA256"


def test_ml_dsa_certificate_is_not_flagged(tmp_path):
    """End-to-end regression for the ML-DSA false positive: a fully post-quantum certificate (ML-DSA
    subject key, ML-DSA signature) must not be reported as quantum-vulnerable."""
    pytest.importorskip("cryptography")
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        pytest.skip("this cryptography build has no ML-DSA support")
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import NameOID

    try:
        key = mldsa.MLDSA65PrivateKey.generate()
    except Exception:  # noqa: BLE001 — OpenSSL backend without ML-DSA
        pytest.skip("backend lacks ML-DSA")
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pq")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(datetime.datetime(2025, 1, 1))
            .not_valid_after(datetime.datetime(2026, 1, 1)).sign(key, None))
    (tmp_path / "pq.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    # progress, not a problem: one quantum-safe finding
    assert [f.category for f in engine.scan_certificates([str(tmp_path)])] == ["quantum-safe"]


def test_pkcs12_key_only(tmp_path):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import NoEncryption, pkcs12

    key = ec.generate_private_key(ec.SECP256R1())
    raw = pkcs12.serialize_key_and_certificates(b"k", key, None, None, NoEncryption())
    f = engine._analyze_pkcs12(raw, "/k.p12", True, "c")
    assert f is not None and f.category == "quantum-vulnerable"
    assert f.detail.startswith("PKCS#12 private key EC-secp256r1")


def test_resolve_cert_overlaps_exact_location():
    certs = [engine.Finding("c", "quantum-vulnerable", "X.509 RSA-2048", location="/k/a.pem")]
    crypto = [engine.Finding("c", "quantum-vulnerable", "RSA", location="/k/a.pem"),     # file-level
              engine.Finding("c", "quantum-vulnerable", "RSA", location="/k/a.pem:4"),
              engine.Finding("c", "quantum-vulnerable", "RSA", location="/k/b.py:1")]
    assert [f.location for f in engine.resolve_cert_overlaps(crypto, certs)] == ["/k/b.py:1", "/k/a.pem"]


# ---------------------------------------------------------------------------
# AST scanner
# ---------------------------------------------------------------------------
AST_PACK = _pack(crypto_rules=[_rule("rsa", "rsa"), _rule("legacy-hash", "md5", status="weakened")])


def test_ast_file_root_and_rule_definition(tmp_path):
    f = tmp_path / "one.py"
    f.write_text("import hashlib\nx = get()[0].attr\nh = hashlib.md5(b'')\n")
    out = engine.scan_crypto_ast(AST_PACK, [str(f), str(tmp_path / "missing")])
    assert [f2.location for f2 in out] == [f"{f}:3"]
    # a single-file root that is not a .py is not AST-scanned
    pk = tmp_path / "evil.pack.sh"
    pk.write_text("import hashlib\nhashlib.md5()\n")
    assert engine.scan_crypto_ast(AST_PACK, [str(pk)]) == []


def test_ast_depth_prune(monkeypatch, tmp_path):
    monkeypatch.setattr(engine, "_CRYPTO_MAX_DEPTH", 1)
    (tmp_path / "a" / "b").mkdir(parents=True)
    (tmp_path / "a" / "mid.py").write_text("import hashlib\nhashlib.md5()\n")
    (tmp_path / "a" / "b" / "deep.py").write_text("import hashlib\nhashlib.md5()\n")
    out = engine.scan_crypto_ast(AST_PACK, [str(tmp_path)])
    assert [Path(f.location.rsplit(":", 1)[0]).name for f in out] == ["mid.py"]


# ---------------------------------------------------------------------------
# Dependency-manifest crypto inventory
# ---------------------------------------------------------------------------
DEP_PACK = _pack(crypto_dependencies=[
    CryptoDependency("cryptography", "pypi", ("RSA",)),
    CryptoDependency("pycryptodome", "pypi"),
    CryptoDependency("rsa", "pypi"),
    CryptoDependency("golang.org/x/crypto", "go"),
])


def test_dep_scan_no_rules_nondir_and_depth(monkeypatch, tmp_path):
    assert engine.scan_dependency_crypto(_pack(), [str(tmp_path)]) == []
    monkeypatch.setattr(engine, "_MAX_WALK_DEPTH", 1)
    (tmp_path / "a" / "b").mkdir(parents=True)
    (tmp_path / "a" / "requirements.txt").write_text("rsa\n")
    (tmp_path / "a" / "b" / "requirements.txt").write_text("rsa\n")
    out = engine.scan_dependency_crypto(DEP_PACK, [str(tmp_path / "missing"), str(tmp_path)])
    assert [Path(f.location).parent.name for f in out] == ["a"]


def test_dep_scan_findings_cap(monkeypatch, tmp_path):
    monkeypatch.setattr(engine, "_MAX_DEP_FINDINGS", 1)
    (tmp_path / "requirements.txt").write_text("rsa\ncryptography\n")
    assert len(engine.scan_dependency_crypto(DEP_PACK, [str(tmp_path)])) == 1


def test_setupcfg_sections_comments_and_continuations(tmp_path):
    p = tmp_path / "setup.cfg"
    p.write_text(
        "[metadata]\n"
        "name = cryptography\n"                  # not an options section: ignored
        "[options]\n"
        "# a comment\n"
        "; another\n"
        "install_requires = cryptography\n"
        "    pycryptodome>=3\n"
        "python_requires = >=3.9\n"              # ends the continuation block
        "    notadep\n"                          # indented, but no longer in a requirements block
        "[options.extras_require]\n"
        "tls = rsa\n")
    assert engine._setupcfg_names(str(p)) == ["cryptography", "pycryptodome", "rsa"]
    assert engine._setupcfg_names(str(tmp_path / "missing")) == []


def test_gomod_single_line_require(tmp_path):
    p = tmp_path / "go.mod"
    p.write_text("module x\n\n// comment\nrequire golang.org/x/crypto v0.1.0\nrequire\n")
    assert engine._gomod_names(str(p)) == ["golang.org/x/crypto"]
    out = engine.scan_dependency_crypto(DEP_PACK, [str(tmp_path)])
    assert [f.detail for f in out] == ["golang.org/x/crypto (go) provides classical crypto"]


@pytest.mark.parametrize("fn, body, parser", [
    ("package.json", json.dumps({"dependencies": {"a": "1", "b": "1", "c": "1"},
                                 "devDependencies": {"d": "1"}}), engine._npm_manifest_names),
    ("pyproject.toml", '[project]\ndependencies = [\n"a",\n"b",\n"c",\n"d",\n]\n', engine._pyproject_names),
    ("Pipfile", "[packages]\na = '*'\nb = '*'\nc = '*'\n", engine._pipfile_names),
    ("setup.cfg", "[options]\ninstall_requires =\n    a\n    b\n    c\n", engine._setupcfg_names),
    ("Cargo.toml", "[dependencies]\na = '1'\nb = '1'\nc = '1'\n", engine._cargo_names),
    ("go.mod", "require (\n a v1\n b v1\n c v1\n)\n", engine._gomod_names),
])
def test_manifest_name_caps(monkeypatch, tmp_path, fn, body, parser):
    p = tmp_path / fn
    p.write_text(body)
    uncapped = parser(str(p))
    assert len(uncapped) >= 3
    monkeypatch.setattr(engine, "_MAX_MANIFEST_NAMES", 2)
    assert parser(str(p)) == uncapped[:2]


# --- line-context rules (anchors / lookaround) skip the whole-file prefilter ----------------------


@pytest.mark.parametrize("pattern,expected", [
    (r"^\s*Kex", True), (r"sha1$", True), (r"\APort", True), (r"end\Z", True), (r"end\z", True),
    (r"rsa(?=\d)", True), (r"rsa(?!\w)", True), (r"(?<=x)rsa", True), (r"(?<!x)rsa", True),
    (r"[^a]rsa", True),  # over-inclusive by design: costs only the optimisation
    (r"crypto/rsa", False), (r"RSA\.generate", False),
])
def test_needs_line_context(pattern, expected):
    assert engine._needs_line_context(pattern) is expected


def test_anchored_rule_finds_per_line_match_the_prefilter_would_drop(tmp_path, pure_python):
    (tmp_path / "sshd_config").write_text("Port 22\r\nKexAlgorithms diffie-hellman-group1-sha1\r\n")
    pack = _pack(crypto_rules=[_rule("kex", r"^\s*KexAlgorithms"), _rule("sha1", r"group1-sha1$")])
    locs = sorted(f.location.rsplit("/", 1)[-1] for f in engine.scan_crypto(pack, [str(tmp_path)]))
    assert locs == ["sshd_config:2", "sshd_config:2"]


def test_anchored_rule_would_be_missed_without_line_context(tmp_path, pure_python, monkeypatch):
    # guards the guard: with line-context detection disabled the old whole-file prefilter misses it
    (tmp_path / "sshd_config").write_text("Port 22\nKexAlgorithms dh\n")
    pack = _pack(crypto_rules=[_rule("kex", r"^\s*KexAlgorithms")])
    monkeypatch.setattr(engine, "_needs_line_context", lambda _p: False)
    assert engine.scan_crypto(pack, [str(tmp_path)]) == []


def test_anchored_rule_without_any_match_emits_no_file_level_finding(tmp_path, pure_python):
    (tmp_path / "a.conf").write_text("nothing to see\n")
    (tmp_path / "b.conf").write_text("x KexAlgorithms mid-line\n")
    pack = _pack(crypto_rules=[_rule("kex", r"^KexAlgorithms")])
    assert engine.scan_crypto(pack, [str(tmp_path)]) == []


def test_anchored_rule_file_level_only_when_a_long_line_matches(tmp_path, pure_python, monkeypatch):
    monkeypatch.setattr(engine, "_MAX_LINE", 40)
    (tmp_path / "hit.conf").write_text("KexAlgorithms " + "x" * 60 + "\n")
    (tmp_path / "miss.conf").write_text("y" * 60 + " KexAlgorithms\n")
    pack = _pack(crypto_rules=[_rule("kex", r"^KexAlgorithms")])
    found = engine.scan_crypto(pack, [str(tmp_path)])
    assert [f.location for f in found] == [str((tmp_path / "hit.conf").resolve())]


def test_anchored_rule_respects_globs_in_prefilter_bypass(tmp_path, pure_python):
    (tmp_path / "app.py").write_text("print('hi')\n")
    (tmp_path / "sshd_config").write_text("KexAlgorithms x\n")
    pack = _pack(crypto_rules=[_rule("kex", r"^KexAlgorithms", globs=("sshd_config",)),
                               _rule("rsa", "crypto/rsa")])
    assert [f.location.rsplit("/", 1)[-1] for f in engine.scan_crypto(pack, [str(tmp_path)])] == ["sshd_config:1"]


def test_hybrid_overlap_resolved_once_across_native_and_python(tmp_path, monkeypatch):
    # native returns the PQ-safe span; the classical rule (a glob Rust can't express) runs in Python.
    # The classical span sits INSIDE the hybrid token and must be suppressed across the engine split.
    f = tmp_path / "tls.go"
    f.write_text("x := tls.X25519MLKEM768\n")
    loc = f"{f.resolve()}:1"
    start = f.read_text().index("X25519MLKEM768")

    class FakeCore:
        def scan(self, roots, rules, *_a):
            assert [r[0] for r in rules] == ["safe"]
            return [("safe", "quantum-safe", "HYBRID", loc, start, start + 14, "high")], []

    monkeypatch.setattr(engine, "_native_core", FakeCore())
    monkeypatch.delenv("ASCLEPIUS_NO_NATIVE", raising=False)
    pack = _pack(crypto_rules=[_rule("safe", "X25519MLKEM768", status="safe", globs=("*.go",)),
                               _rule("ecdh", "X25519", globs=("[a-z]*.go",))])
    assert [x.detail for x in engine.scan_crypto(pack, [str(tmp_path)])] == ["HYBRID"]


# --- _sha256 is TOCTOU-safe (no symlink follow, no FIFO block, bounded) --------------------------


def test_sha256_regular_file_and_cap(tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"abc")
    assert engine._sha256(str(f)) == hashlib.sha256(b"abc").hexdigest()
    assert engine._sha256(str(f), max_bytes=3) == hashlib.sha256(b"abc").hexdigest()
    assert engine._sha256(str(f), max_bytes=2) is None  # grew past the caller's cap: refuse
    assert engine._sha256(str(tmp_path / "missing")) is None


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="no O_NOFOLLOW on this platform")
def test_sha256_does_not_follow_a_symlink(tmp_path):
    target = tmp_path / "outside"
    target.write_bytes(b"secret")
    link = tmp_path / "link"
    link.symlink_to(target)
    assert engine._sha256(str(link)) is None


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs on this platform")
def test_sha256_does_not_block_on_a_fifo(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    assert engine._sha256(str(fifo)) is None  # returns immediately instead of hanging the scan


def test_sha256_read_error_returns_none(tmp_path, monkeypatch):
    f = tmp_path / "a.bin"
    f.write_bytes(b"abc")

    def boom(_fd, _n):
        raise OSError(5, "EIO")

    monkeypatch.setattr(engine.os, "read", boom)
    assert engine._sha256(str(f)) is None


def test_scope_digest_follows_an_operator_given_symlinked_file_root(tmp_path):
    real = tmp_path / "real.txt"
    real.write_bytes(b"x")
    link = tmp_path / "root-link.txt"
    link.symlink_to(real)
    count, digest, truncated = engine.scope_digest(str(link))
    assert count == 1 and digest and not truncated
