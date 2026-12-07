"""Edge / error-path coverage for `asclepius.rollup` (estate aggregation of scan-result JSON).

Complements tests/test_rollup.py: hostile counts (bool / NaN / Infinity), undecodable files,
resolve() failures, the file-count and findings caps, non-dict findings, and every optional
block of `format_text`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from asclepius import rollup


def _write(path: Path, findings, **extra) -> Path:
    data = {"findings": findings, **extra}
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


# --------------------------------------------------------------------------- _safe_int


@pytest.mark.parametrize(
    ("value", "expected"),
    [(True, 0), (False, 0), (7, 7), (3.9, 3), ("5", 0), ([1], 0), (None, 0),
     (float("nan"), 0), (float("inf"), 0), (float("-inf"), 0)],
)
def test_safe_int_coerces_hostile_values(value, expected):
    assert rollup._safe_int(value) == expected


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity", "1e999"])
def test_nonfinite_indicator_count_does_not_crash(tmp_path, literal):
    # Regression: json.loads accepts NaN / Infinity (and 1e999 overflows to inf); int() on those
    # raised ValueError / OverflowError and crashed the whole rollup on one hostile result file.
    f = tmp_path / "hostile.json"
    f.write_text('{"findings": [], "clean": true, "indicators_found": ' + literal + "}", encoding="utf-8")
    r = rollup.aggregate([str(f)])
    assert r["sources"]["count"] == 1
    assert r["sources"]["scanned"][0]["indicators_found"] == 0
    assert r["sources"]["unreadable"] == []


# --------------------------------------------------------------------------- _load_result


def test_undecodable_file_is_unreadable_not_crash(tmp_path):
    bad = tmp_path / "bin.json"
    bad.write_bytes(b"\xff\xfe\x00garbage")  # invalid UTF-8 -> UnicodeDecodeError (a ValueError)
    assert rollup._load_result(bad) is None
    r = rollup.aggregate([str(bad)])
    assert r["sources"]["count"] == 0
    assert r["sources"]["unreadable"] == [str(bad)]


def test_load_result_oserror_returns_none(tmp_path):
    # a directory can't be opened for reading -> OSError swallowed
    assert rollup._load_result(tmp_path) is None


@pytest.mark.parametrize("payload", ["[]", '{"findings": {}}', '{"no": "findings"}', "[[[["])
def test_load_result_rejects_non_result_shapes(tmp_path, payload):
    f = tmp_path / "x.json"
    f.write_text(payload, encoding="utf-8")
    assert rollup._load_result(f) is None


# --------------------------------------------------------------------------- discover


def test_discover_skips_path_whose_resolve_fails(tmp_path, monkeypatch):
    good = _write(tmp_path / "good.json", [])
    bad = _write(tmp_path / "bad.json", [])
    real_resolve = Path.resolve

    def resolve(self, *a, **kw):
        if self.name == "bad.json":
            raise OSError("ELOOP")
        return real_resolve(self, *a, **kw)

    monkeypatch.setattr(Path, "resolve", resolve)
    files, truncated = rollup.discover([str(good), str(bad)])
    assert files == [good]
    assert truncated is False


def test_discover_file_cap_across_arguments(tmp_path, monkeypatch):
    monkeypatch.setattr(rollup, "_MAX_FILES", 2)
    paths = [str(_write(tmp_path / f"r{i}.json", [])) for i in range(4)]
    files, truncated = rollup.discover(paths)
    assert len(files) == 2
    assert truncated is True


def test_discover_file_cap_within_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(rollup, "_MAX_FILES", 3)
    for i in range(5):
        _write(tmp_path / f"r{i}.json", [])
    files, truncated = rollup.discover([str(tmp_path)])
    assert len(files) == 3
    assert truncated is True
    assert files == sorted(files)


def test_discover_ignores_missing_paths(tmp_path):
    files, truncated = rollup.discover([str(tmp_path / "nope.json")])
    assert files == [] and truncated is False


# --------------------------------------------------------------------------- aggregate


def test_non_dict_findings_are_skipped(tmp_path):
    f = _write(tmp_path / "a.json",
               ["str", 1, None, ["x"], {"severity": "high", "category": "quantum-vulnerable", "ecosystem": "npm"}],
               pack="p1")
    r = rollup.aggregate([str(f)])
    t = r["totals"]
    assert t["findings"] == 1
    assert t["by_severity"] == {"high": 1}
    assert t["by_ecosystem"] == {"npm": 1}
    assert t["by_pack"] == {"p1": 1}
    assert t["failing_indicators"] == 1


def test_findings_cap_truncates_and_stops_further_files(tmp_path, monkeypatch):
    monkeypatch.setattr(rollup, "_MAX_FINDINGS", 3)
    d = tmp_path / "estate"
    d.mkdir()
    _write(d / "a.json", [{"severity": "low"}] * 2)
    _write(d / "b.json", [{"severity": "low"}] * 2)
    _write(d / "c.json", [{"severity": "low"}] * 2)
    r = rollup.aggregate([str(d)])
    assert r["totals"]["findings"] == 3
    assert r["totals"]["truncated"] is True
    # a.json fully, b.json partially; c.json never processed
    assert [Path(s["file"]).name for s in r["sources"]["scanned"]] == ["a.json", "b.json"]
    assert "TRUNCATED" in rollup.format_text(r)


def test_low_confidence_critical_does_not_fail_gate(tmp_path):
    f = _write(tmp_path / "a.json", [{"severity": "critical", "confidence": "low"},
                                     {"severity": "critical"}])
    assert rollup.aggregate([str(f)])["totals"]["failing_indicators"] == 1


# --------------------------------------------------------------------------- format_text


def test_format_text_all_optional_blocks(tmp_path):
    good = _write(tmp_path / "a.json", [
        {"severity": "high", "category": "quantum-vulnerable", "baseline_status": "new"},
        {"severity": "medium", "category": "quantum-safe", "baseline_status": "unchanged"},
        {"severity": "low", "category": "quantum-weakened"},
    ], targets_scanned=["/srv/app"])
    bad = tmp_path / "broken.json"
    bad.write_text("{not json", encoding="utf-8")
    r = rollup.aggregate([str(good), str(bad)])
    assert r["post_quantum"] == {"vulnerable": 1, "weakened": 1, "safe": 1, "migration_progress": 0.5}
    assert r["baseline"] == {"new": 1, "unchanged": 1, "covered": 2, "total_findings": 3}
    assert r["sources"]["scanned"][0]["source"] == "/srv/app"
    text = rollup.format_text(r)
    assert "1 scan(s), 1 unreadable" in text
    assert "migration progress           : 50.0% of Shor-breakable+PQ assets already PQ" in text
    assert "vs baseline    : 1 new, 1 unchanged (2 of 3 findings baseline-tracked)" in text
    assert "unreadable sources (skipped — NOT counted, and the estate is treated as not-clean):" in text
    assert text.rstrip().endswith(str(bad))


def test_format_text_migration_na_and_minimal(tmp_path):
    f = _write(tmp_path / "a.json", [{"severity": "low", "category": "quantum-weakened"}])
    text = rollup.format_text(rollup.aggregate([str(f)]))
    assert "migration progress           : n/a" in text
    assert "vs baseline" not in text
    assert "unreadable" not in text
    empty = rollup.format_text(rollup.aggregate([]))
    assert "total findings : 0" in empty
    assert "by severity" not in empty and "post-quantum" not in empty


# --- inaccessible inputs are reported (fail closed), never silently dropped ---------------------


def test_missing_input_is_reported_unreadable_and_fails_gate(tmp_path):
    good = tmp_path / "good.json"
    _write(good, [])
    data = rollup.aggregate([str(good), str(tmp_path / "missing-host.json")])
    assert data["sources"]["count"] == 1
    assert any("missing-host.json" in u for u in data["sources"]["unreadable"])


def test_discover_records_missing_and_special_inputs(tmp_path):
    bad: list[str] = []
    fifo = tmp_path / "fifo.json"
    if hasattr(os, "mkfifo"):
        os.mkfifo(fifo)
    files, _ = rollup.discover([str(tmp_path / "nope.json"), str(fifo)], bad)
    assert files == []
    assert str(tmp_path / "nope.json") in bad
    if hasattr(os, "mkfifo"):
        assert str(fifo) in bad


def test_stat_error_on_input_is_recorded_not_raised(tmp_path, monkeypatch):
    target = tmp_path / "r.json"
    _write(target, [])
    real_is_dir = Path.is_dir

    def boom(self):
        if self == target:
            raise PermissionError(13, "denied")
        return real_is_dir(self)

    monkeypatch.setattr(Path, "is_dir", boom)
    bad: list[str] = []
    files, _ = rollup.discover([str(target)], bad)
    assert files == [] and bad == [str(target)]


def test_unlistable_dir_is_recorded(tmp_path, monkeypatch):
    d = tmp_path / "results"
    d.mkdir()
    _write(d / "r.json", [])
    real_scandir = os.scandir

    def deny(path):
        if Path(path) == d:
            raise PermissionError(13, "denied")
        return real_scandir(path)

    monkeypatch.setattr(rollup.os, "scandir", deny)
    bad: list[str] = []
    files, _ = rollup.discover([str(d)], bad)
    assert files == [] and bad == [str(d)]


def test_unstatable_entry_in_dir_is_recorded(tmp_path, monkeypatch):
    d = tmp_path / "results"
    d.mkdir()
    ok, locked = d / "a.json", d / "b.json"
    _write(ok, [])
    _write(locked, [])
    real_is_file = Path.is_file

    def boom(self):
        if self == locked:
            raise PermissionError(13, "denied")
        return real_is_file(self)

    monkeypatch.setattr(Path, "is_file", boom)
    bad: list[str] = []
    files, _ = rollup.discover([str(d)], bad)
    assert files == [ok] and bad == [str(locked)]


def test_cli_rollup_unreadable_path_exits_1_not_traceback(tmp_path, capsys):
    from asclepius import cli

    good = tmp_path / "good.json"
    _write(good, [])
    rc = cli.main(["rollup", str(good), str(tmp_path / "gone.json")])
    assert rc == 1
    assert "gone.json" in capsys.readouterr().out


# --------------------------------------------------------------------------- 0.1.0 supply-chain results


def test_clean_result_from_an_unknown_pack_is_counted(tmp_path):
    # The classifier reads the result only: a pack that is not installed here is not evidence.
    f = _write(tmp_path / "a.json", [], pack="not-installed-here", targets_scanned=["codebase"])
    r = rollup.aggregate([str(f)])
    assert r["sources"]["skipped"] == []
    assert r["sources"]["count"] == 1 and r["sources"]["scanned"][0]["pack"] == "not-installed-here"


@pytest.mark.parametrize("targets", [["host"], ["sbom:bom.json"], 3])
def test_supply_chain_targets_are_skipped_with_their_pack_id(tmp_path, targets):
    f = _write(tmp_path / "a.json", [{"severity": "high", "category": "package"}], pack="old-pack",
               targets_scanned=targets)
    r = rollup.aggregate([str(f)])
    assert r["sources"]["count"] == 0 and r["totals"]["findings"] == 0
    assert r["sources"]["skipped"] == [{"file": str(f), "pack": "old-pack"}]


@pytest.mark.parametrize("targets", [None, True, "host", [], ["codebase"], [7, None]])
def test_other_target_shapes_are_kept(tmp_path, targets):
    extra = {} if targets is None else {"targets_scanned": targets}
    f = _write(tmp_path / "a.json", [], pack="pq-readiness", **extra)
    assert rollup.aggregate([str(f)])["sources"]["skipped"] == []


def test_non_string_pack_field_is_unattributed_not_skipped(tmp_path):
    f = _write(tmp_path / "a.json", [{"severity": "info", "category": "x"}], pack=["not", "a", "string"])
    r = rollup.aggregate([str(f)])
    assert r["sources"]["skipped"] == [] and r["totals"]["by_pack"] == {"(unattributed)": 1}
