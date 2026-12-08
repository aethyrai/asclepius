"""The tool ignores its OWN report files in a scanned tree, and says so.

`asc attest .` writes attestation.json, its .sig and the CBOM into the tree. They name every
algorithm that was found, so the next scan used to count them as crypto, and the tree digest
changed on each run. A skip needs the full shape of an asclepius report — a name or one marker key
is not enough (CWE-693) — and every skip is disclosed.
"""
import json

import pytest

from asclepius import cli, engine, ownreports, packs

pytestmark = pytest.mark.usefixtures("real_signer")   # the signing commands need the signer program

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
RSA = "key = rsa.generate_private_key(65537, 2048)\nshared = ML_KEM_768.encaps(pk)\n"


@pytest.fixture
def tree(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text(RSA)
    sec, pub = tmp_path / "k.sec", tmp_path / "k.pub"
    assert cli.main(["keygen", "--secret-out", str(sec), "--public-out", str(pub)]) == 0
    return src, sec


def _attest(src, sec):
    assert cli.main(["attest", str(src), "--secret", str(sec), "-o", str(src / "attestation.json")]) == 0
    return json.loads((src / "attestation.json").read_text())


def test_two_attest_runs_in_the_tree_give_equal_findings_summary_and_digest(tree):
    src, sec = tree
    first = _attest(src, sec)
    second = _attest(src, sec)
    assert second["findings"] == first["findings"] and second["summary"] == first["summary"]
    assert second["subject"]["content_digest"] == first["subject"]["content_digest"]
    assert second["subject"]["files_scanned"] == first["subject"]["files_scanned"] == 1
    assert first["coverage"]["own_reports_skipped"] == {"count": 0, "sample": []}
    skipped = second["coverage"]["own_reports_skipped"]
    assert skipped["count"] == 2
    assert sorted(p.rsplit("/", 1)[1] for p in skipped["sample"]) == ["attestation.cbom.json", "attestation.json"]


def test_pq_scan_after_attest_has_no_finding_from_a_report_and_discloses_the_skip(tree, capsys):
    src, sec = tree
    _attest(src, sec)
    capsys.readouterr()
    assert cli.main(["pq-scan", str(src), "--format", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert {f["location"].rsplit("/", 1)[1].split(":")[0] for f in out["findings"]} == {"a.py"}
    assert out["coverage"]["own_reports_skipped"]["count"] == 2
    assert cli.main(["pq-scan", str(src)]) == 0
    assert "2 asclepius report file(s) in the tree were NOT scanned" in capsys.readouterr().out


def test_a_saved_scan_result_is_an_own_report(tree, capsys):
    src, _ = tree
    assert cli.main(["pq-scan", str(src), "--format", "json"]) == 0
    (src / "results.json").write_text(capsys.readouterr().out)
    assert [p.rsplit("/", 1)[1] for p in ownreports.own_report_files(str(src))] == ["results.json"]


def test_native_and_python_paths_agree_with_a_report_in_the_tree(tree, monkeypatch):
    src, sec = tree
    _attest(src, sec)

    def keys():
        found, _cs, own = cli._pq_scan(PACK, str(src))
        return sorted((f.category, f.detail, f.location) for f in found), own

    default = keys()
    monkeypatch.setenv("ASCLEPIUS_NO_NATIVE", "1")
    assert keys() == default and len(default[1]) == 2


# --- CWE-693: "this is a report" is not a claim a tree can make cheaply -------------------------
PEM = "-----BEGIN RSA PRIVATE KEY-----\\nMIIEow\\n-----END RSA PRIVATE KEY-----"


@pytest.mark.parametrize("body", [
    '{"tool": "asclepius", "note": "RSA ECDSA"}',                                  # one marker key
    '{"tool": "asclepius", "type": "pq-readiness-attestation", "x": "ECDSA P-256"}',       # two marker keys
    '{"bomFormat": "CycloneDX", "components": [{"type": "library", "name": "ECDSA P-256"}]}',   # not our CBOM
    '["tool", "asclepius", "ECDSA P-256"]',                                                # not an object
    '{"tool": "asclepius", "type": "pq-readiness-attestation", "ECDSA P-256" broken json',   # does not parse
])
def test_a_file_with_only_a_marker_is_scanned(tmp_path, body):
    (tmp_path / "attestation.json").write_text(body)
    assert ownreports.own_report_files(str(tmp_path)) == []
    assert any("attestation.json" in f.location for f in cli._pq_findings(PACK, str(tmp_path)))


def test_a_full_shape_report_with_key_material_is_scanned(tree):
    src, sec = tree
    att = _attest(src, sec)
    att["findings"].append({"category": "quantum-safe", "detail": PEM.replace("\\n", "\n"), "location": "x"})
    (src / "attestation.json").write_text(json.dumps(att, indent=2))
    own = [p.rsplit("/", 1)[1] for p in ownreports.own_report_files(str(src))]
    assert own == ["attestation.cbom.json"]
    assert any("attestation.json" in f.location for f in cli._pq_findings(PACK, str(src)))


def test_a_report_name_alone_is_not_enough(tmp_path):
    (tmp_path / "attestation.cbom.json").write_text('{"algo": "RSA-2048 with ECDSA"}')
    assert ownreports.own_report_files(str(tmp_path)) == []


def test_a_json_file_without_the_tool_name_is_never_parsed(tmp_path, monkeypatch):
    (tmp_path / "big.json").write_text('{"k": "RSA"}')
    monkeypatch.setattr(ownreports.json, "loads", lambda _t: pytest.fail("parsed a file with no marker"))
    assert ownreports.own_report_files(str(tmp_path)) == []


def test_reports_in_excluded_directories_and_unreadable_files_are_not_listed(tree, monkeypatch):
    src, sec = tree
    _attest(src, sec)
    nm = src / "node_modules"
    nm.mkdir()
    (nm / "attestation.json").write_text((src / "attestation.json").read_text())
    assert len(ownreports.own_report_files(str(src))) == 2
    monkeypatch.setattr(engine, "_read_text_capped", lambda _p: None)
    assert ownreports.own_report_files(str(src)) == []
    assert ownreports.own_report_files(str(src / "nope")) == []


def test_the_digest_skips_a_report_and_its_signature_only(tree):
    src, sec = tree
    before = engine.scope_digest(str(src))
    _attest(src, sec)
    own = ownreports.own_report_files(str(src))
    assert engine.scope_digest(str(src), skip=ownreports.digest_skip_paths(own)) == before
    assert engine.scope_digest(str(src))[0] == 4          # without the skip: a.py + 3 evidence files
    (src / "stray.sig").write_bytes(b"x")                 # a .sig that belongs to no report still counts
    assert engine.scope_digest(str(src), skip=ownreports.digest_skip_paths(own))[0] == 2


def test_dashboard_results_and_the_estate_scan_disclose_skipped_reports(tree, tmp_path):
    src, sec = tree
    _attest(src, sec)
    assert cli._scan_result_json(PACK, str(src))["coverage"]["own_reports_skipped"]["count"] == 2
    out = tmp_path / "site"
    assert cli.main(["dashboard", str(src), "--build", str(out), "--no-open"]) == 0
    assert json.loads((out / "results.json").read_text())["coverage"]["own_reports_skipped"]["count"] == 2


def test_a_report_shape_with_a_malformed_finding_is_scanned(tmp_path):
    (tmp_path / "r.json").write_text(json.dumps({
        "tool": "asclepius", "version": "0.2.0", "pack": "pq-readiness", "targets_scanned": ["codebase"],
        "clean": False, "indicators_found": 1, "findings": ["ECDSA P-256"]}))
    assert ownreports.own_report_files(str(tmp_path)) == []


def test_own_reports_below_the_depth_limit_are_not_listed(tree, monkeypatch):
    src, sec = tree
    deep = src / "a" / "b"
    deep.mkdir(parents=True)
    _attest(src, sec)
    (deep / "attestation.json").write_text((src / "attestation.json").read_text())
    assert len(ownreports.own_report_files(str(src))) == 3
    monkeypatch.setattr(engine, "_CRYPTO_MAX_DEPTH", 1)
    assert len(ownreports.own_report_files(str(src))) == 2


def test_sarif_and_migrate_disclose_skipped_reports(tree, tmp_path, capsys):
    src, sec = tree
    _attest(src, sec)
    capsys.readouterr()
    assert cli.main(["pq-scan", str(src), "--format", "sarif"]) == 0
    cap = capsys.readouterr()
    assert json.loads(cap.out)["runs"][0]["properties"]["asclepius:own-reports-skipped"] == "2"
    assert "were NOT scanned" in cap.err
    assert cli.main(["migrate", str(src), "-o", str(tmp_path / "plan")]) == 0
    assert "were NOT scanned" in capsys.readouterr().err
