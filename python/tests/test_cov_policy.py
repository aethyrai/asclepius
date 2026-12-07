"""Coverage for CI gating policy discovery, validation, expiry, and baseline parsing (policy.py)."""

from __future__ import annotations

import json
from datetime import date

import pytest

from asclepius import policy
from asclepius.engine import Finding


def _f(loc: str = "a.py:1") -> Finding:
    return Finding("src", "quantum-vulnerable", "RSA (Shor-breakable)", location=loc)


# --- find_policy ------------------------------------------------------------------
def test_find_policy_none(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert policy.find_policy() is None


@pytest.mark.parametrize("name", [".asclepius.yml", ".asclepius.yaml", "asclepius-policy.yml"])
def test_find_policy_each_name(tmp_path, monkeypatch, name):
    monkeypatch.chdir(tmp_path)
    (tmp_path / name).write_text("fail_on: critical\n")
    assert policy.find_policy() == tmp_path / name


def test_find_policy_precedence_and_ignores_dirs(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".asclepius.yml").mkdir()            # a directory is not a policy file
    (tmp_path / ".asclepius.yaml").write_text("")
    (tmp_path / "asclepius-policy.yml").write_text("")
    assert policy.find_policy() == tmp_path / ".asclepius.yaml"


# --- load_policy errors --------------------------------------------------------------
def test_load_policy_too_large(tmp_path, monkeypatch):
    p = tmp_path / "p.yml"
    p.write_text("fail_on: high\n")
    monkeypatch.setattr(policy, "_MAX_BYTES", 4)
    with pytest.raises(policy.PolicyError, match="too large"):
        policy.load_policy(p)


def test_load_policy_missing_file(tmp_path):
    with pytest.raises(policy.PolicyError, match="cannot read policy"):
        policy.load_policy(tmp_path / "nope.yml")


@pytest.mark.parametrize("text", ["- a\n- b\n", "just a string\n", "42\n"])
def test_load_policy_non_mapping(tmp_path, text):
    p = tmp_path / "p.yml"
    p.write_text(text)
    with pytest.raises(policy.PolicyError, match="must be a mapping"):
        policy.load_policy(p)


def test_load_policy_ignore_not_list(tmp_path):
    p = tmp_path / "p.yml"
    p.write_text("ignore: {category: file-marker}\n")
    with pytest.raises(policy.PolicyError, match="ignore must be a list"):
        policy.load_policy(p)


def test_load_policy_empty_file_is_default(tmp_path):
    p = tmp_path / "p.yml"
    p.write_text("")
    pol = policy.load_policy(p)
    assert pol.fail_on == "high" and pol.ignore == []


# --- expiry parsing -------------------------------------------------------------------
@pytest.mark.parametrize("bad", ["next quarter", "2026-13-01", "03/01/2026", "tomorrow"])
def test_unparseable_expiry_is_rejected_at_load(tmp_path, bad):
    # a mistyped expiry used to keep the rule active FOREVER (a temporary exception made permanent)
    p = tmp_path / "p.yml"
    p.write_text(f"ignore:\n  - {{category: quantum-vulnerable, expires: '{bad}'}}\n")
    with pytest.raises(policy.PolicyError, match="ignore rule 1: expires .* is not a date"):
        policy.load_policy(p)


def test_unparseable_expiry_in_a_hand_built_policy_fails_closed():
    rule = {"category": "quantum-vulnerable", "expires": "next quarter"}
    assert policy._expired(rule, date(2026, 1, 1)) is True       # treated as expired: no longer hides
    kept, suppressed = policy.apply_ignore([_f()], policy.Policy(ignore=[rule]), today=date(2026, 1, 1))
    assert kept == [_f()] and suppressed == 0


@pytest.mark.parametrize("good,expired", [("2020-01-01", True), ("2999-01-01", False),
                                          ("2020-01-01 10:30:00", True)])
def test_valid_expiry_forms(tmp_path, good, expired):
    p = tmp_path / "p.yml"
    p.write_text(f"ignore:\n  - {{category: quantum-vulnerable, expires: {good}}}\n")  # YAML date/datetime
    kept, _ = policy.apply_ignore([_f()], policy.load_policy(p), today=date(2026, 1, 1))
    assert (kept == [_f()]) is expired


def test_yaml_date_expiry_is_honoured(tmp_path):
    p = tmp_path / "p.yml"
    p.write_text("ignore:\n  - {category: quantum-vulnerable, expires: 2020-01-01}\n")
    pol = policy.load_policy(p)
    kept, suppressed = policy.apply_ignore([_f()], pol, today=date(2026, 1, 1))
    assert kept == [_f()] and suppressed == 0      # expired -> no longer suppresses


# --- read_baseline edge cases ----------------------------------------------------------
def test_read_baseline_too_large(tmp_path, monkeypatch):
    p = tmp_path / "b.json"
    p.write_text(json.dumps({"baseline_counts": {"k": 1}}))
    monkeypatch.setattr(policy, "_MAX_BYTES", 2)
    assert policy.read_baseline(str(p)) == {}


@pytest.mark.parametrize("payload", ["[1, 2]", '"x"', "null", "7"])
def test_read_baseline_non_object(tmp_path, payload):
    p = tmp_path / "b.json"
    p.write_text(payload)
    assert policy.read_baseline(str(p)) == {}


def test_read_baseline_legacy_keys_format(tmp_path):
    p = tmp_path / "b.json"
    k = policy.finding_key(_f())
    p.write_text(json.dumps({"baseline_keys": [k, 5, None]}))
    assert policy.read_baseline(str(p)) == {k: 1}
    new, fixed = policy.diff([_f("a.py:99")], policy.read_baseline(str(p)))
    assert new == [] and fixed == 0                # line shift is not a new finding


def test_read_baseline_unknown_shape(tmp_path):
    p = tmp_path / "b.json"
    p.write_text(json.dumps({"something": "else"}))
    assert policy.read_baseline(str(p)) == {}
    p.write_text(json.dumps({"baseline_keys": "not-a-list"}))
    assert policy.read_baseline(str(p)) == {}


def test_read_baseline_filters_bad_counts(tmp_path):
    p = tmp_path / "b.json"
    p.write_text(json.dumps({"baseline_counts": {"a": 2, "b": 0, "c": -1, "d": "3", "e": 1.5}}))
    assert policy.read_baseline(str(p)) == {"a": 2}


def test_read_baseline_missing_and_corrupt(tmp_path):
    assert policy.read_baseline(str(tmp_path / "nope.json")) == {}
    p = tmp_path / "b.json"
    p.write_text("{not json")
    assert policy.read_baseline(str(p)) == {}
