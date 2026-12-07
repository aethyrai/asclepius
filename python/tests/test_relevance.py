"""Migration-relevance tiering: source/cert is actionable, docs/tests/lockfiles/data are mentions."""
from asclepius import engine


def test_source_and_cert_are_actionable():
    assert engine.finding_relevance("app/src/server.py:3") == "source"
    assert engine.finding_relevance("certs/server.crt:1") == "cert"
    assert "source" in engine.ACTIONABLE_RELEVANCE and "cert" in engine.ACTIONABLE_RELEVANCE


def test_docs_tests_locks_data_are_mentions():
    assert engine.finding_relevance("README.md:10") == "doc"
    assert engine.finding_relevance("docs/spec.rst:1") == "doc"
    assert engine.finding_relevance("Cargo.lock:1866") == "config"
    assert engine.finding_relevance("pkg/package-lock.json:5") == "config"
    assert engine.finding_relevance("tests/test_crypto.py:1") == "test"
    assert engine.finding_relevance("src/__tests__/x.ts:1") == "test"
    assert engine.finding_relevance("build/run.log:99") == "data"
    for loc in ("README.md:1", "x.log:1", "tests/a.py:1", "go.sum:1"):
        assert engine.finding_relevance(loc) not in engine.ACTIONABLE_RELEVANCE
