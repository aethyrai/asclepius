"""Every result states its coverage with the block of the signed attestation (issue #28).

One function builds the block. The scan result and the attestation of one tree hold equal blocks, so
the signed and the unsigned statement of what a scan covered cannot differ."""
import json
import os

import fake_signer
import pytest

from asclepius import cli, ownreports, packs, report, rollup

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
RSA = "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
# the keys of the coverage block of an attestation, schema_version "3": a golden copy
BLOCK_KEYS = {
    "excluded_dirs", "excluded_dir_markers", "max_depth", "scans", "own_reports_skipped", "suppressed_lines",
    "certificate_parser", "settings", "templated_settings", "unclassified_config_algorithms", "settings_note",
    "excluded_classes", "archives_unexamined", "unreadable_paths", "unreadable_sample", "note"}
ATTESTATION_KEYS = {
    "schema_version", "tool", "version", "type", "timestamp", "subject", "pack", "quantum_ready", "coverage",
    "readiness_criterion", "summary", "findings", "risk_inputs"}
needs_nonroot = pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads all")


@pytest.fixture
def tree(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text(RSA)
    (src / "sshd_config").write_text("KexAlgorithms curve25519-sha256,brand-new-kex@example.org\n")
    (src / "b.py").write_text(RSA.rstrip() + "  # pq-allow\n")
    return src


def _scan_json(path, capsys):
    capsys.readouterr()
    assert cli.main(["pq-scan", str(path), "--format", "json"]) == 0
    return json.loads(capsys.readouterr().out)


def test_results_and_attestation_share_one_coverage_block(tree, tmp_path, capsys):
    att = cli._attestation_dict(PACK, str(tree), None, None, module=fake_signer.MODULE)
    out = _scan_json(tree, capsys)
    assert "scope" not in out and out["coverage"] == att["coverage"]
    assert cli._scan_result_json(PACK, str(tree))["coverage"] == att["coverage"]
    built = tmp_path / "site"
    cli._build_web_pack(built, scan_path=str(tree), pack=PACK, secret=None, public=None, framework=None)
    assert json.loads((built / "results.json").read_text())["coverage"] == att["coverage"]
    assert ownreports.is_own_report(out)


def test_coverage_block_is_full_when_nothing_to_report(tmp_path, capsys):
    (tmp_path / "ok.py").write_text("x = 1\n")
    out = _scan_json(tmp_path, capsys)
    cov = out["coverage"]
    assert set(cov) == BLOCK_KEYS
    assert cov["unreadable_paths"] == 0 and cov["unreadable_sample"] == []
    assert cov["suppressed_lines"] == {"count": 0, "sample": []}
    assert cov["own_reports_skipped"] == {"count": 0, "sample": []}
    assert cov["settings"]["files_read"] == 0
    assert out["unreadable"] == [] and out["unreadable_truncated"] is False
    assert ownreports.is_own_report(out)


def test_the_coverage_builder_is_the_one_source_of_the_attestation_block(tree):
    scanned = cli._pq_scan(PACK, str(tree))
    block, full = cli._scan_coverage(str(tree), scanned[1], scanned[2])
    assert block == cli._attestation_dict(PACK, str(tree), None, None, prescanned=scanned)["coverage"]
    assert block == cli._coverage_block(str(tree), scanned[1], scanned[2], (0, []), 0) and full == []


def test_unreadable_full_list_capped_with_flag(monkeypatch):
    monkeypatch.setattr(report, "UNREADABLE_CAP", 3)
    paths = [f"/r/d{i}" for i in range(5)]
    res = report.build_result(PACK, [], ["codebase"], coverage={"unreadable_paths": 5}, unreadable=paths)
    assert res["unreadable"] == paths[:3] and res["unreadable_truncated"] is True
    res = report.build_result(PACK, [], ["codebase"], coverage={"unreadable_paths": 2}, unreadable=paths[:2])
    assert res["unreadable"] == paths[:2] and res["unreadable_truncated"] is False
    assert report.UNREADABLE_CAP == 3


def test_a_result_writes_a_control_character_of_an_unreadable_path_as_text():
    res = report.build_result(PACK, [], ["codebase"], coverage={"unreadable_paths": 1}, unreadable=["/r/a\x1b[31m"])
    assert "\x1b" not in res["unreadable"][0]


def test_a_result_without_a_coverage_block_has_no_unreadable_keys():
    res = report.build_result(PACK, [], ["codebase"])
    assert "coverage" not in res and "unreadable" not in res and "unreadable_truncated" not in res


@needs_nonroot
def test_unreadable_paths_are_in_the_block_and_in_the_full_list(tmp_path, capsys):
    (tmp_path / "ok.py").write_text("x = 1\n")
    locked = [tmp_path / f"locked{i:02d}" for i in range(25)]
    for d in locked:
        d.mkdir()
        d.chmod(0)
    try:
        out = _scan_json(tmp_path, capsys)
        att = cli._attestation_dict(PACK, str(tmp_path), None, None, module=fake_signer.MODULE)
    finally:
        for d in locked:
            d.chmod(0o700)
    cov = out["coverage"]
    assert cov["unreadable_paths"] == 25 and len(cov["unreadable_sample"]) == 20
    assert sorted(out["unreadable"]) == sorted(str(d) for d in locked) and out["unreadable_truncated"] is False
    assert set(cov["unreadable_sample"]) <= set(out["unreadable"])
    assert out["clean"] is False and att["coverage"] == cov and att["quantum_ready"] is False
    assert ownreports.is_own_report(out)


def test_unreadable_entries_pass_the_path_form():
    def doc(entries, flag=False):
        base = report.build_result(PACK, [], ["codebase"], coverage={"unreadable_paths": len(entries)})
        return {**base, "unreadable": entries, "unreadable_truncated": flag}   # as a file on disk holds it

    assert ownreports.is_own_report(doc(["/r/not/there/dir"]))             # existence is NOT required
    assert not ownreports.is_own_report(doc(["/r/a\x1b[31m"]))             # no control character
    assert not ownreports.is_own_report(doc(["rsa.generate_private_key(public_exponent=65537, key_size=2048)"]))
    assert not ownreports.is_own_report(doc([{"kty": "RSA"}]))
    assert not ownreports.is_own_report(doc([], flag="no"))
    assert not ownreports.is_own_report({**doc([]), "scope": {"unreadable_count": 0}})   # the old key


def test_rollup_reads_results_with_scope_and_with_coverage(tmp_path, capsys):
    new = report.build_result(PACK, [], ["codebase"], coverage={"unreadable_paths": 0}, unreadable=[])
    old = {k: v for k, v in new.items() if k not in ("coverage", "unreadable", "unreadable_truncated")}
    old["scope"] = {"settings_files_read": 1}
    (tmp_path / "new.json").write_text(json.dumps(new))
    (tmp_path / "old.json").write_text(json.dumps(old))
    assert cli.main(["rollup", str(tmp_path / "new.json"), str(tmp_path / "old.json"), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["sources"]["count"] == 2
    assert rollup.aggregate([str(tmp_path / "old.json")])["sources"]["count"] == 1


def test_attestation_unchanged_by_the_shared_builder(tree):
    att = cli._attestation_dict(PACK, str(tree), None, None, module=fake_signer.MODULE)
    assert set(att) == ATTESTATION_KEYS | {"signer"} and att["schema_version"] == "3"
    assert set(att["coverage"]) == BLOCK_KEYS
    assert list(att["coverage"])[:4] == ["excluded_dirs", "excluded_dir_markers", "max_depth", "scans"]
    assert set(att["coverage"]["settings"]) == {
        "scanned", "files_read", "skipped_long_lines", "unreadable_files", "truncated", "templated"}
    assert ownreports.report_kind(att) == "attestation"


def test_the_tui_model_gets_the_coverage_block(tree):
    scanned = cli._pq_scan(PACK, str(tree))
    result = cli._result_for(PACK, str(tree), scanned)
    assert result["coverage"]["suppressed_lines"]["count"] == 1 and result["unreadable"] == []


def test_a_settings_block_makes_the_dashboard_and_tui_result_not_clean(tmp_path):
    """Fail closed on each path that builds a result, not only `pq-scan` (review T1-2)."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "sshd_config").write_text("KexAlgorithms brand-new-kex@example.org\n")
    scanned = cli._pq_scan(PACK, str(src))
    assert scanned[0] == [] and scanned[1].blocks_readiness
    assert cli._result_for(PACK, str(src), scanned)["clean"] is False            # the TUI path
    built = tmp_path / "site"
    cli._build_web_pack(built, scan_path=str(src), pack=PACK, secret=None, public=None, framework=None)
    assert json.loads((built / "results.json").read_text())["clean"] is False    # the dashboard build
    (src / "sshd_config").write_text("KexAlgorithms mlkem768x25519-sha256\n")
    assert cli._result_for(PACK, str(src), cli._pq_scan(PACK, str(src)))["clean"] is True
