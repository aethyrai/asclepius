"""Policy (ignore-list + fail threshold) and baseline/diff for CI gating."""

import pytest

from asclepius import cli, engine, policy
from asclepius.engine import Finding


def _f(cat="quantum-vulnerable", detail="RSA", loc="/a/x.py:3"):
    return Finding("codebase", cat, detail, loc)


def test_load_policy(tmp_path):
    p = tmp_path / "pol.yml"
    p.write_text("fail_on: critical\nignore:\n  - {category: quantum-weakened}\n")
    pol = policy.load_policy(p)
    assert pol.fail_on == "critical"
    assert pol.ignore == [{"category": "quantum-weakened"}]


def test_load_policy_rejects_bad_fail_on(tmp_path):
    p = tmp_path / "pol.yml"
    p.write_text("fail_on: banana\n")
    with pytest.raises(policy.PolicyError):
        policy.load_policy(p)


def test_apply_ignore_by_category_location_detail():
    findings = [_f(detail="RSA"), _f(cat="quantum-weakened", detail="MD5"), _f(loc="/vendor/y.py:1")]
    pol = policy.Policy(ignore=[{"category": "quantum-weakened"}, {"location": "/vendor/*"}])
    kept, suppressed = policy.apply_ignore(findings, pol)
    assert suppressed == 2
    assert [f.detail for f in kept] == ["RSA"]


def test_empty_rule_never_suppresses_all():
    kept, suppressed = policy.apply_ignore([_f()], policy.Policy(ignore=[{}]))
    assert suppressed == 0 and len(kept) == 1


def test_failing_levels(monkeypatch):
    # No shipped category is critical, so register one to exercise the "critical" threshold.
    monkeypatch.setitem(engine.SEVERITY, "test-critical", "critical")
    items = [_f(cat="test-critical"), _f(cat="quantum-vulnerable"), _f(cat="quantum-weakened")]
    assert policy.failing(items, "never") == []
    assert len(policy.failing(items, "critical")) == 1
    assert len(policy.failing(items, "high")) == 2


def test_finding_key_strips_line():
    assert policy.finding_key(_f(loc="/a/x.py:3")) == policy.finding_key(_f(loc="/a/x.py:99"))


def test_baseline_roundtrip_and_garbage(tmp_path):
    bp = tmp_path / "base.json"
    findings = [_f(detail="RSA"), _f(cat="quantum-weakened", detail="MD5")]
    assert policy.write_baseline(str(bp), findings) == 2
    assert policy.finding_key(findings[0]) in policy.read_baseline(str(bp))
    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    assert policy.read_baseline(str(bad)) == {}


def test_ignore_rule_without_matcher_key_suppresses_nothing():
    # FAIL-OPEN guard: a comment-only / typo'd rule must NOT suppress everything
    pol = policy.Policy(ignore=[{"reason": "accepted", "id": "GHSA-x"}])
    kept, suppressed = policy.apply_ignore([_f(cat="quantum-weakened"), _f()], pol)
    assert suppressed == 0 and len(kept) == 2


def test_load_policy_drops_matcherless_rules(tmp_path):
    p = tmp_path / "pol.yml"
    p.write_text("ignore:\n  - {reason: doc-only}\n  - {category: quantum-weakened}\n")
    assert policy.load_policy(p).ignore == [{"category": "quantum-weakened"}]


def test_load_policy_missing_or_bombed_raises(tmp_path):
    with pytest.raises(policy.PolicyError):
        policy.load_policy("/no/such/policy.yml")              # missing -> PolicyError (not crash)
    bomb = tmp_path / "bomb.yml"
    bomb.write_text("a: " + "[" * 3000 + "]" * 3000 + "\n")    # deep-nesting bomb
    with pytest.raises(policy.PolicyError):
        policy.load_policy(bomb)


def test_expired_ignore_rule_does_not_suppress():
    expired = policy.Policy(ignore=[{"category": "quantum-weakened", "expires": "2000-01-01"}])
    _, suppressed = policy.apply_ignore([_f(cat="quantum-weakened")], expired)
    assert suppressed == 0
    active = policy.Policy(ignore=[{"category": "quantum-weakened", "expires": "2999-01-01"}])
    _, suppressed2 = policy.apply_ignore([_f(cat="quantum-weakened")], active)
    assert suppressed2 == 1


def test_baseline_multiset_second_occurrence_is_new():
    base = {policy.finding_key(_f()): 1}
    new, fixed = policy.diff([_f(loc="/a/x.py:1"), _f(loc="/a/x.py:9")], base)
    assert len(new) == 1 and fixed == 0  # same key, baseline allows 1 -> 2nd occurrence is new


def test_finding_key_no_delimiter_collision():
    a = _f(detail="A\tB", loc="/f.py:1")
    b = _f(detail="A", loc="B\t/f.py:1")  # collides under a naive tab-join
    assert policy.finding_key(a) != policy.finding_key(b)


def test_cli_explicit_bad_or_missing_policy_hard_fails(tmp_path):
    src = tmp_path / "s"
    src.mkdir()
    (src / "a.py").write_text("x = 1\n")
    bad = tmp_path / "pol.yml"
    bad.write_text("fail_on: nope\n")
    assert cli.main(["pq-scan", str(src), "--policy", str(bad)]) == 2          # malformed
    assert cli.main(["pq-scan", str(src), "--policy", str(tmp_path / "x.yml")]) == 2  # missing


def test_cli_pq_baseline_blocks_only_new(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("rsa.generate_private_key()\n")
    base = tmp_path / "base.json"
    assert cli.main(["pq-scan", str(src), "--write-baseline", str(base)]) == 0  # advisory
    # existing RSA is in the baseline -> no new -> passes even with --fail-on-vulnerable
    assert cli.main(["pq-scan", str(src), "--baseline", str(base), "--fail-on-vulnerable"]) == 0
    # a NEW vulnerable usage appears -> regression -> fails
    (src / "b.py").write_text("ec.generate_private_key()\n")
    assert cli.main(["pq-scan", str(src), "--baseline", str(base), "--fail-on-vulnerable"]) == 1
