"""False-positive reductions found by scanning real repositories.

Virtualenvs and CMake build trees are skipped by what they CONTAIN (not their name), benchmarks and
test vectors are tiered as tests, and hybrids written out in text (X-Wing, "ML-KEM-768 + X25519")
count as PQ-safe. Recall must not drop: real classical crypto next to all of this is still found.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from _web import web_source

from asclepius import cli, engine, packs

PQ = packs.load_pack(packs.resolve_pack("pq-readiness"))
_RSA = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\n"


@pytest.fixture
def pure_python(monkeypatch):
    monkeypatch.setattr(engine, "_native_core", None)


def _estate(root: Path) -> Path:
    """Our code + every kind of noise that a scan of real repositories found."""
    (root / "app").mkdir(parents=True)
    (root / "app" / "keys.py").write_text(_RSA)                          # real: must be found
    venv = root / ".venv-train"                                          # non-standard venv name
    (venv / "lib" / "python3.12" / "site-packages" / "cryptography").mkdir(parents=True)
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
    (venv / "lib" / "python3.12" / "site-packages" / "cryptography" / "rsa.py").write_text(_RSA)
    conda = root / "conda" / "lib" / "site-packages" / "lib"             # no pyvenv.cfg, just site-packages
    conda.mkdir(parents=True)
    (conda / "x.py").write_text(_RSA)
    build = root / "build-release"                                       # ESP-IDF / CMake build tree
    build.mkdir()
    (build / "CMakeCache.txt").write_text("CMAKE_BUILD_TYPE:STRING=Release\n")
    (build / "gen.c").write_text("mbedtls_rsa_init(&ctx); /* RSA */\n")
    return root


def _locs(findings) -> set[str]:
    return {Path(f.location.split(":")[0]).name for f in findings}


# --- directory skipping -----------------------------------------------------------------------------


def test_crypto_prune_markers_and_names(tmp_path):
    for d in ("venv-gpu", "cmake-out", "site-packages", "src", "node_modules"):
        (tmp_path / d).mkdir()
    (tmp_path / "venv-gpu" / "pyvenv.cfg").write_text("")
    (tmp_path / "cmake-out" / "CMakeCache.txt").write_text("")
    names = ["venv-gpu", "cmake-out", "site-packages", "src", "node_modules"]
    engine._crypto_prune(str(tmp_path), names)
    assert names == ["src"]


def test_pq_scan_skips_venvs_and_build_trees_but_finds_our_code(tmp_path, pure_python):
    root = _estate(tmp_path)
    found = engine.scan_crypto(PQ, [str(root)])
    assert _locs(found) == {"keys.py"}


def test_root_that_is_itself_a_venv_is_still_scanned(tmp_path, pure_python):
    # the operator pointed us AT it: markers prune subdirectories only, never the requested root
    (tmp_path / "pyvenv.cfg").write_text("")
    (tmp_path / "keys.py").write_text(_RSA)
    assert _locs(engine.scan_crypto(PQ, [str(tmp_path)])) == {"keys.py"}


def test_scope_digest_and_certificate_walks_skip_markers_too(tmp_path):
    root = _estate(tmp_path)
    count, _digest, _trunc = engine.scope_digest(str(root))
    assert count == 1  # only app/keys.py is hashed


def test_attestation_discloses_skip_markers(tmp_path):
    (tmp_path / "keys.py").write_text(_RSA)
    att = cli._attestation_dict(PQ, str(tmp_path), None, None)
    assert att["coverage"]["excluded_dir_markers"] == ["pyvenv.cfg", "CMakeCache.txt"]
    assert "site-packages" in att["coverage"]["excluded_dirs"]


def test_native_skips_the_same_directories(tmp_path, monkeypatch):
    pytest.importorskip("asclepius_core", reason="native accelerator not installed")
    root = _estate(tmp_path)
    monkeypatch.delenv("ASCLEPIUS_NO_NATIVE", raising=False)
    nat, _unsupported = engine.scan_crypto_native(PQ, [str(root)])
    py = engine._scan_crypto_py(PQ, [str(root)])
    key = lambda f: (f.location, f.category, f.detail, f.confidence)  # noqa: E731
    assert sorted(map(key, nat)) == sorted(map(key, py))
    assert _locs(nat) == {"keys.py"}


# --- relevance tiers --------------------------------------------------------------------------------


@pytest.mark.parametrize("path,tier", [
    ("crypto-lib/benches/classical_comparison.rs", "test"),
    ("x/benchmarks/rsa_bench.go", "test"),
    ("crypto/test-vectors/rsa.json", "test"),
    ("crypto/testvectors/kat.rs", "test"),
    ("src/vectors/math.rs", "source"),      # a plain `vectors/` dir can be real code: not demoted
    ("src/benchmarking.rs", "source"),      # a segment match, not a substring match
])
def test_bench_and_vector_dirs_are_test_tier(path, tier):
    assert engine.finding_relevance(path + ":1") == tier


def test_dashboard_classifier_uses_the_same_test_segments():
    js = web_source()
    m = re.search(r"var _TESTSEG = /\(\^\|\\/\)\(([^)]*)\)", js)
    assert m, "could not find _TESTSEG in the dashboard source"
    assert set(m.group(1).split("|")) == set(engine._TEST_SEGMENTS)


# --- textual hybrids ---------------------------------------------------------------------------------


@pytest.mark.parametrize("line", [
    'leg: "X-Wing (ML-KEM-768 + X25519)",',
    'note = "ML-KEM-768 + X25519 hybrid (draft-connolly-cfrg-xwing-kem)"',
    "kex = X25519 + ML-KEM-768",
    "groups: X25519MLKEM768",
])
def test_textual_hybrid_is_safe_not_vulnerable(tmp_path, pure_python, line):
    (tmp_path / "kem.rs").write_text(line + "\n")
    cats = {f.category for f in engine.scan_crypto(PQ, [str(tmp_path)])}
    assert cats == {"quantum-safe"}


def test_plain_x25519_is_still_vulnerable_and_maxwing_is_not_a_hybrid(tmp_path, pure_python):
    (tmp_path / "a.rs").write_text("let k = x25519_dalek::StaticSecret::random();\nlet maxWing = 3;\n")
    found = engine.scan_crypto(PQ, [str(tmp_path)])
    assert {f.category for f in found} == {"quantum-vulnerable"}
