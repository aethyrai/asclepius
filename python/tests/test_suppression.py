"""A `pq-allow` marker sets a finding aside. The daily scan honours it. Every such line is disclosed
in each output, and a SIGNED statement is not "ready" while one exists (maintainer decision)."""
import json

import fake_signer
import pytest

from asclepius import cli, configscan, engine, ownreports, packs

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
RSA = "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)"


@pytest.fixture
def tree(tmp_path):
    src = tmp_path / "a"
    src.mkdir()
    (src / "k.py").write_text(RSA + "  # pq-allow\n")
    (src / "nginx.conf").write_text("ssl_ciphers ECDHE-RSA-AES256-SHA; # pq-allow: legacy peer\n")
    (src / "clean.py").write_text("x = 1  # pq-allow: just a note\n")
    return src


def test_only_a_marker_that_hides_a_finding_is_listed(tree):
    # the tls-suite pattern also matches the nginx line; the CLI merges this list with the settings
    # reader's list as a set, so each output counts the line once
    assert [s.rsplit("/", 1)[1] for s in engine.suppressed_lines([str(tree)], PACK)] == ["k.py:1", "nginx.conf:1"]
    assert len(engine.suppressed_lines([str(tree)])) == 3            # no pack: every marker line
    cs = configscan.scan_configs_detailed(PACK, [str(tree)])
    assert [s.rsplit("/", 1)[1] for s in cs.suppressed] == ["nginx.conf:1"] and cs.findings == []


def test_a_marker_on_a_safe_setting_or_a_removed_name_hides_nothing(tmp_path):
    (tmp_path / "sshd_config").write_text(
        "KexAlgorithms mlkem768x25519-sha256  # pq-allow\nHostKeyAlgorithms -ssh-rsa  # pq-allow\n# pq-allow\n")
    assert configscan.scan_configs_detailed(PACK, [str(tmp_path)]).suppressed == []


def test_the_daily_scan_honours_the_marker_and_every_output_lists_the_lines(tree, capsys):
    assert cli.main(["pq-scan", str(tree), "--fail-on-vulnerable", "--format", "json"]) == 0
    cap = capsys.readouterr()
    out = json.loads(cap.out)
    assert out["findings"] == [] and out["coverage"]["suppressed_lines"]["count"] == 2
    assert sorted(s.rsplit("/", 1)[1] for s in out["coverage"]["suppressed_lines"]["sample"]) == [
        "k.py:1", "nginx.conf:1"]
    assert "2 finding line(s) are set aside by the marker pq-allow" in cap.err
    assert ownreports.is_own_report(out)
    assert cli.main(["pq-scan", str(tree)]) == 0
    text = capsys.readouterr().out
    assert "set aside by the marker pq-allow" in text and "k.py:1" in text
    assert cli.main(["pq-scan", str(tree), "--format", "sarif"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["runs"][0]["properties"]["asclepius:suppressed-lines"].startswith("2: ")
    assert ownreports.is_own_report(sarif)
    assert cli.main(["pq-scan", str(tree), "--format", "cbom"]) == 0
    meta = {p["name"]: p["value"] for p in json.loads(capsys.readouterr().out)["metadata"]["properties"]}
    assert meta["asclepius:suppressed-lines"].startswith("2: ")


def test_a_signed_statement_is_not_ready_while_a_finding_is_set_aside(tree):
    att = cli._attestation_dict(PACK, str(tree), None, None, module=fake_signer.MODULE)
    assert att["summary"]["quantum_vulnerable"] == 0 and att["quantum_ready"] is False
    assert att["coverage"]["suppressed_lines"]["count"] == 2
    assert "pq-allow" in att["readiness_criterion"] and "blocks the claim" in att["readiness_criterion"]
    assert ownreports.report_kind(att) == "attestation"


def test_the_same_tree_without_the_marker_reports_the_finding(tmp_path):
    (tmp_path / "k.py").write_text(RSA + "\n")
    att = cli._attestation_dict(PACK, str(tmp_path), None, None, module=fake_signer.MODULE)
    assert att["summary"]["quantum_vulnerable"] == 1 and att["coverage"]["suppressed_lines"]["count"] == 0


def test_a_marker_on_a_line_with_no_crypto_does_not_block(tmp_path, capsys):
    (tmp_path / "clean.py").write_text("x = 1  # pq-allow: just a note\n")
    att = cli._attestation_dict(PACK, str(tmp_path), None, None, module=fake_signer.MODULE)
    assert att["quantum_ready"] is True and att["coverage"]["suppressed_lines"] == {"count": 0, "sample": []}
    assert cli.main(["pq-scan", str(tmp_path), "--format", "json"]) == 0
    # the block is always full (issue #28): a count of zero, not an absent key
    assert json.loads(capsys.readouterr().out)["coverage"]["suppressed_lines"] == {"count": 0, "sample": []}


def test_the_search_is_bounded_and_skips_excluded_directories_and_bad_rules(tmp_path, monkeypatch):
    (tmp_path / "many.py").write_text((RSA + "  # pq-allow\n") * 30)
    nm = tmp_path / "node_modules"
    nm.mkdir()
    (nm / "x.py").write_text(RSA + "  # pq-allow\n")
    assert len(engine.suppressed_lines([str(tmp_path)], PACK)) == 30
    cs = configscan.ConfigScan(suppressed=[f"x:{i}" for i in range(30)])
    assert cs.suppressed_scope["count"] == 30 and len(cs.suppressed_scope["sample"]) == 20
    assert engine.suppressed_lines([str(tmp_path / "nope")], PACK) == []
    odd = packs.from_dict({"id": "o", "name": "o", "crypto_indicators": [
        {"id": "risky", "name": "R", "patterns": ["(a+)+b"]}, {"id": "bad", "name": "B", "patterns": ["rsa("]},
        {"id": "safe", "name": "S", "status": "safe", "patterns": ["rsa"]}]})
    assert engine.suppressed_lines([str(tmp_path)], odd) == []        # no usable rule: nothing is hidden
    monkeypatch.setattr(engine, "_read_text_capped", lambda _p: None)
    assert engine.suppressed_lines([str(tmp_path)], PACK) == []


def test_dashboard_results_and_migrate_disclose_them(tree, tmp_path, capsys):
    assert cli._scan_result_json(PACK, str(tree))["coverage"]["suppressed_lines"]["count"] == 2
    assert cli.main(["migrate", str(tree), "-o", str(tmp_path / "plan")]) == 0
    assert "pq-allow" in capsys.readouterr().err


def test_evidence_says_when_the_certificate_parser_is_absent(tmp_path, monkeypatch, capsys):
    (tmp_path / "a.txt").write_text("hello\n")
    att = cli._attestation_dict(PACK, str(tmp_path), None, None, module=fake_signer.MODULE)
    assert att["coverage"]["certificate_parser"].startswith("cryptography ")
    import builtins

    real = builtins.__import__

    def no_crypto(name, *a, **k):
        if name == "cryptography" or name.startswith("cryptography."):
            raise ImportError(name)
        return real(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", no_crypto)
    att = cli._attestation_dict(PACK, str(tmp_path), None, None, module=fake_signer.MODULE)
    assert att["coverage"]["certificate_parser"] == "not installed"
    assert ownreports.report_kind(att) == "attestation"
    assert cli.main(["pq-scan", str(tmp_path), "--format", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["coverage"]["certificate_parser"] == "not installed" and ownreports.is_own_report(out)
    (tmp_path / "k.pem").write_text("-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n")
    found = engine.scan_certificates([str(tmp_path)])
    assert "unread key/cert material" in found[0].detail and "classical" not in found[0].detail
