import json

from asclepius import engine, report
from asclepius.packs import Pack


def _pack(**kw) -> Pack:
    base = dict(id="pq-readiness", name="test")
    base.update(kw)
    return Pack(**base)  # type: ignore[arg-type]


def test_sarif_is_valid_2_1_0():
    findings = [
        engine.Finding("codebase", "quantum-vulnerable", "RSA", location="/src/keys.py:3"),
        engine.Finding("codebase", "quantum-weakened", "MD5", location="/src/hash.py:9"),
        engine.Finding("codebase", "quantum-dependency", "rsa (pypi) provides RSA", location="requirements"),
    ]
    out = json.loads(report.format_sarif(_pack(), findings))
    assert out["version"] == "2.1.0"
    run = out["runs"][0]
    assert run["tool"]["driver"]["name"] == "asclepius"

    levels = {r["ruleId"]: r["level"] for r in run["results"]}
    assert levels["quantum-vulnerable"] == "warning"  # high -> warning
    assert levels["quantum-weakened"] == "note"       # info -> note

    # file path -> physicalLocation; a location without a path separator -> no location
    vuln = next(r for r in run["results"] if r["ruleId"] == "quantum-vulnerable")
    assert vuln["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "/src/keys.py:3"
    dep = next(r for r in run["results"] if r["ruleId"] == "quantum-dependency")
    assert "locations" not in dep


def test_build_result_excludes_info_from_count():
    findings = [engine.Finding("codebase", "quantum-weakened", "MD5", location="/src/hash.py:9")]
    res = report.build_result(_pack(), findings, ["codebase"])
    assert res["indicators_found"] == 0
    assert res["clean"] is True
    assert len(res["findings"]) == 1  # still reported, just not counted as failing


def test_json_round_trips():
    findings = [engine.Finding("codebase", "quantum-vulnerable", "RSA", location="/src/keys.py:3")]
    res = report.build_result(_pack(), findings, ["codebase"])
    parsed = json.loads(report.format_json(res))
    assert parsed["indicators_found"] == 1
    assert parsed["findings"][0]["category"] == "quantum-vulnerable"


def test_build_result_includes_the_coverage_block_and_the_unreadable_list():
    res = report.build_result(_pack(), [], ["codebase"], {"unreadable_paths": 1}, unreadable=["/a"])
    assert res["coverage"] == {"unreadable_paths": 1} and res["unreadable"] == ["/a"] and "scope" not in res


def _gated_findings():
    new = engine.Finding("codebase", "quantum-vulnerable", "RSA", location="/src/new.py:1")
    old = engine.Finding("codebase", "quantum-dependency", "rsa (pypi) provides RSA", location="/src/req.txt",
                         ecosystem="pypi")
    gating = {"fail_on": "high", "suppressed": 0,
              "baseline": {"path": "b.json", "new": 1, "unchanged": 1, "fixed": 0, "_new_ids": frozenset({id(new)})}}
    return [new, old], gating


def test_build_result_annotates_baseline_status_and_hides_internal_keys():
    findings, gating = _gated_findings()
    res = report.build_result(_pack(), findings, ["codebase"], gating=gating)
    assert [f["baseline_status"] for f in res["findings"]] == ["new", "unchanged"]
    assert res["findings"][1]["ecosystem"] == "pypi"
    assert res["gating"]["baseline"] == {"path": "b.json", "new": 1, "unchanged": 1, "fixed": 0}
    json.dumps(res)  # the internal id set never reaches the serialised result


def test_sarif_annotates_baseline_state_and_ecosystem():
    findings, gating = _gated_findings()
    results = json.loads(report.format_sarif(_pack(), findings, gating))["runs"][0]["results"]
    assert [r["baselineState"] for r in results] == ["new", "unchanged"]
    assert results[1]["properties"]["ecosystem"] == "pypi"


def test_pq_scan_json_and_sarif_without_a_baseline(tmp_path, monkeypatch, capsys):
    # Restored from the removed test_gating_output.py, for the pq-scan path that stays.
    from asclepius import cli

    monkeypatch.chdir(tmp_path)                      # no auto-discovered policy file
    src = tmp_path / "src"
    src.mkdir()
    (src / "keys.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n"
                                 "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    assert cli.main(["pq-scan", str(src), "--format", "json"]) == 0
    findings = json.loads(capsys.readouterr().out)["findings"]
    assert findings and all(f["pack_id"] == "pq-readiness" for f in findings)
    assert all("ecosystem" not in f for f in findings)          # omitted when empty
    assert all("baseline_status" not in f for f in findings)    # no baseline in use
    assert cli.main(["pq-scan", str(src), "--format", "sarif"]) == 0
    results = json.loads(capsys.readouterr().out)["runs"][0]["results"]
    assert results and all("baselineState" not in r for r in results)
    assert all("ecosystem" not in r["properties"] for r in results)
