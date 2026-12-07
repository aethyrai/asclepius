"""Estate rollup — aggregate many scan/pq-scan JSON results into one fleet report."""

import json

from asclepius import cli, rollup


def _result(findings, pack="pq-readiness", targets=("codebase",), indicators=0, clean=True):
    return {
        "tool": "asclepius", "version": "0.1.0", "pack": pack,
        "targets_scanned": list(targets), "indicators_found": indicators, "clean": clean,
        "findings": findings,
    }


def test_aggregate_totals_and_pq_progress(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps(_result([
        {"severity": "high", "category": "quantum-vulnerable", "detail": "RSA", "pack_id": "pq-readiness"},
        {"severity": "info", "category": "quantum-safe", "detail": "ML-KEM", "pack_id": "pq-readiness"},
    ], indicators=1, clean=False)))
    (tmp_path / "b.json").write_text(json.dumps(_result([
        {"severity": "info", "category": "quantum-dependency", "detail": "rsa (npm)", "ecosystem": "npm",
         "pack_id": "custom-crypto"},
    ], pack="custom-crypto")))
    r = rollup.aggregate([str(tmp_path)])
    assert r["sources"]["count"] == 2
    assert r["sources"]["skipped"] == []
    assert r["totals"]["findings"] == 3
    assert r["totals"]["by_severity"] == {"high": 1, "info": 2}
    assert r["totals"]["by_category"]["quantum-vulnerable"] == 1
    assert r["totals"]["by_ecosystem"]["npm"] == 1
    assert r["totals"]["by_pack"]["pq-readiness"] == 2 and r["totals"]["by_pack"]["custom-crypto"] == 1
    assert r["post_quantum"]["migration_progress"] == 0.5  # 1 safe / (1 vuln + 1 safe)


def test_supply_chain_result_is_skipped_not_counted(tmp_path, capsys):
    (tmp_path / "a.json").write_text(json.dumps(_result([
        {"severity": "high", "category": "quantum-vulnerable", "detail": "RSA", "pack_id": "pq-readiness"},
    ], indicators=1, clean=False)))
    (tmp_path / "b.json").write_text(json.dumps(_result([
        {"severity": "high", "category": "npm-package", "detail": "evil@1", "ecosystem": "npm", "pack_id": "evil"},
    ], pack="evil", targets=("host",), indicators=1, clean=False)))
    r = rollup.aggregate([str(tmp_path)])
    assert r["sources"]["count"] == 1
    assert r["sources"]["skipped"] == [{"file": str(tmp_path / "b.json"), "pack": "evil"}]
    assert r["totals"]["findings"] == 1 and "npm-package" not in r["totals"]["by_category"]
    assert cli.main(["rollup", str(tmp_path)]) == 1   # the PQ finding still gates
    err = capsys.readouterr().err
    assert f"skipped {tmp_path / 'b.json'}: supply-chain result from pack 'evil' (not supported since 0.2.0)" in err


def test_clean_result_from_a_pack_not_installed_here_is_counted(tmp_path, capsys):
    (tmp_path / "a.json").write_text(json.dumps(_result([], pack="team-crypto-rules")))
    (tmp_path / "b.json").write_text(json.dumps(_result([], pack="old", targets=("sbom:bom.json",))))
    assert cli.main(["rollup", str(tmp_path), "--format", "json"]) == 0
    captured = capsys.readouterr()
    out = json.loads(captured.out)
    assert out["sources"]["count"] == 1 and out["sources"]["scanned"][0]["pack"] == "team-crypto-rules"
    assert "team-crypto-rules" not in captured.err
    assert "supply-chain result from pack 'old'" in captured.err


def test_only_supply_chain_results_is_a_setup_failure(tmp_path, capsys):
    (tmp_path / "old.json").write_text(json.dumps(_result([], pack="evil", targets=("host",))))
    assert cli.main(["rollup", str(tmp_path)]) == 2
    assert "no readable scan-result JSON" in capsys.readouterr().err


def test_unreadable_files_counted_not_crashed(tmp_path):
    (tmp_path / "g.json").write_text(json.dumps(_result([{"severity": "info", "category": "x"}])))
    (tmp_path / "bad.json").write_text("not json{")
    (tmp_path / "n.json").write_text("[1, 2, 3]")  # valid json but not a result object
    r = rollup.aggregate([str(tmp_path)])
    assert r["sources"]["count"] == 1
    assert len(r["sources"]["unreadable"]) == 2


def test_size_cap_skips_oversized(tmp_path, monkeypatch):
    monkeypatch.setattr(rollup, "_MAX_FILE_BYTES", 4)
    f = tmp_path / "a.json"
    f.write_text(json.dumps(_result([{"severity": "info", "category": "x"}])))
    r = rollup.aggregate([str(f)])
    assert r["sources"]["count"] == 0 and len(r["sources"]["unreadable"]) == 1


def test_baseline_rollup(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps(_result([
        {"severity": "high", "category": "quantum-vulnerable", "detail": "RSA", "baseline_status": "new"},
        {"severity": "high", "category": "quantum-vulnerable", "detail": "ECC", "baseline_status": "unchanged"},
    ])))
    r = rollup.aggregate([str(tmp_path)])
    assert r["baseline"] == {"new": 1, "unchanged": 1, "covered": 2, "total_findings": 2}


def test_no_pq_block_when_no_pq_findings(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps(_result([{"severity": "high", "category": "npm-package"}])))
    assert "post_quantum" not in rollup.aggregate([str(tmp_path)])


def test_discover_mixes_files_and_dirs(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps(_result([])))
    (tmp_path / "notes.txt").write_text("ignore me")
    found, truncated = rollup.discover([str(tmp_path)])
    assert [f.name for f in found] == ["a.json"] and truncated is False


def test_no_double_count_on_overlapping_paths(tmp_path):
    # passing a file AND its parent dir must not count it twice (HIGH review finding)
    f = tmp_path / "a.json"
    f.write_text(json.dumps(_result([{"severity": "high", "category": "quantum-vulnerable"}], indicators=1)))
    r = rollup.aggregate([str(f), str(tmp_path), str(f)])
    assert r["sources"]["count"] == 1 and r["totals"]["findings"] == 1


def test_migration_progress_excludes_weakened(tmp_path):
    # weakened (Grover/legacy, non-blocking) must NOT depress the % — denominator is vuln+safe
    (tmp_path / "a.json").write_text(json.dumps(_result(
        [{"severity": "info", "category": "quantum-safe"}] * 9
        + [{"severity": "high", "category": "quantum-vulnerable"}]
        + [{"severity": "info", "category": "quantum-weakened"}] * 10)))
    pq = rollup.aggregate([str(tmp_path)])["post_quantum"]
    assert pq["weakened"] == 10 and pq["migration_progress"] == 0.9  # 9 / (9 + 1), weakened excluded


def test_migration_progress_na_when_only_weakened(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps(_result(
        [{"severity": "info", "category": "quantum-weakened"}] * 3)))
    pq = rollup.aggregate([str(tmp_path)])["post_quantum"]
    assert pq["migration_progress"] is None  # zero Shor-breakable exposure ≠ "0% migrated"


def test_baseline_block_reports_coverage(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps(_result(
        [{"severity": "high", "category": "quantum-vulnerable", "baseline_status": "new"}]
        + [{"severity": "high", "category": "quantum-vulnerable"}] * 4)))  # 4 non-baseline
    b = rollup.aggregate([str(tmp_path)])["baseline"]
    assert b == {"new": 1, "unchanged": 0, "covered": 1, "total_findings": 5}


def test_unattributed_pack_reconciles_total(tmp_path):
    # a finding with no pack_id and a result with empty pack still appears in by_pack
    (tmp_path / "a.json").write_text(json.dumps(_result([{"severity": "info", "category": "x"}], pack="")))
    r = rollup.aggregate([str(tmp_path)])
    assert r["totals"]["by_pack"].get("(unattributed)") == 1
    assert sum(r["totals"]["by_pack"].values()) == r["totals"]["findings"]


def test_hostile_indicators_type_does_not_crash(tmp_path):
    (tmp_path / "a.json").write_text(
        '{"pack":"p","targets_scanned":["h"],"indicators_found":"boom","clean":true,'
        '"findings":[{"severity":"high","category":"quantum-vulnerable"}]}')
    r = rollup.aggregate([str(tmp_path)])
    assert r["sources"]["scanned"][0]["indicators_found"] == 0  # degraded, not crashed
    assert r["totals"]["findings"] == 1


def test_severity_is_terminal_sanitised(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps(_result([{"severity": "\x1b[31mPWN\x07", "category": "x"}])))
    txt = rollup.format_text(rollup.aggregate([str(tmp_path)]))
    assert "\x1b" not in txt and "\x07" not in txt


def test_cli_rollup_json_and_fleet_gate(tmp_path, capsys):
    (tmp_path / "a.json").write_text(json.dumps(_result(
        [{"severity": "high", "category": "quantum-vulnerable", "detail": "RSA"}], indicators=1, clean=False)))
    code = cli.main(["rollup", str(tmp_path), "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    assert out["type"] == "estate-rollup" and out["totals"]["findings"] == 1
    assert code == 1  # a source had indicators -> fleet gate trips


def test_cli_rollup_no_sources_exits_2(tmp_path):
    (tmp_path / "x.json").write_text("garbage{")
    assert cli.main(["rollup", str(tmp_path)]) == 2


def test_cli_rollup_text_to_output_file(tmp_path):
    f = tmp_path / "a.json"
    f.write_text(json.dumps(_result([{"severity": "info", "category": "quantum-safe", "detail": "ML-KEM"}])))
    out = tmp_path / "roll.txt"
    assert cli.main(["rollup", str(f), "-o", str(out)]) == 0
    text = out.read_text()
    assert "estate rollup" in text and "migration progress" in text
