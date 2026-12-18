"""Compliance control lists and the OMB M-26-15 plan format.

Every control id must match the id form of its framework, and must name the document section that
justifies it. The OMB plan sections come verbatim from docs/standards/omb-m-26-15.md.
"""
import json
import re
from pathlib import Path

import pytest
from _web import web_source

from asclepius import cli, frameworks, mitigation, packs

ROOT = Path(__file__).resolve().parents[2]
PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
UNFILLED = "NOT FILLED BY THE SCAN. The owner must complete this section."


def test_every_control_matches_its_id_pattern_and_has_a_source():
    for key, controls in frameworks.CONTROLS.items():
        assert controls, key
        for c in controls:
            assert re.fullmatch(frameworks.CONTROL_ID_PATTERNS[key], c.control), (key, c.control)
            assert c.framework and c.revision and c.title and c.source


def test_an_unknown_control_id_fails_the_pattern():
    assert not re.fullmatch(frameworks.CONTROL_ID_PATTERNS["nist-800-53"], "PQC-transition")
    assert not re.fullmatch(frameworks.CONTROL_ID_PATTERNS["nist-800-171"], "SC-13")


def test_only_frameworks_read_from_a_primary_document_are_offered(monkeypatch):
    assert set(frameworks.CONTROLS) == {"nist-800-53", "nist-800-171", "omb-m-26-15", "cmmc", "cnsa-2.0"}
    assert set(frameworks.CONTROL_ID_PATTERNS) == set(frameworks.CONTROLS)
    assert frameworks.PENDING_VERIFICATION == {}          # every list was read from its document
    assert not frameworks.is_pending("nist-800-53") and not frameworks.is_pending(None)
    monkeypatch.setitem(frameworks.PENDING_VERIFICATION, "new-framework", ())
    assert frameworks.is_pending("New-Framework ") and frameworks.controls_for("new-framework") is None


def test_each_record_in_docs_standards_names_the_rows_of_its_framework():
    docs = ROOT / "docs" / "standards"
    cmmc = (docs / "cmmc-assessment-guide-l2.md").read_text()
    for c in frameworks.CONTROLS["cmmc"]:
        assert f"| {c.control} | {c.title} |" in cmmc, c.control
    cnsa = (docs / "cnsa-2.0-faq.md").read_text()
    for name in ("ML-KEM-1024", "ML-DSA-87", "SHA-384 or SHA-512", "256-bit keys", "LMS", "XMSS"):
        assert name in cnsa
    for record in (cmmc, cnsa):
        assert "SHA-256 of the PDF" in record and "Retrieved" in record


def test_rows_the_maintainer_removed_stay_out():
    every = {c.control for rows in frameworks.CONTROLS.values() for c in rows}
    assert not every & {"SC-28", "SC-28(1)", "IA-7", "3.13.16", "SC.L2-3.13.16", "PQC-transition"}


def test_rows_with_a_known_limit_state_it():
    by_id = {c.control: c for rows in frameworks.CONTROLS.values() for c in rows}
    assert "module validation (FIPS 140, CMVP) is not examined" in by_id["3.13.11"].source
    # r3 does not say "FIPS-validated": its limit text must not imply that it does
    assert "organization-defined types of cryptography" in by_id["03.13.11"].source
    assert "FIPS" not in by_id["03.13.11"].source
    assert "cryptographic assets only" in by_id["CM-8"].source
    assert "module validation (FIPS 140, CMVP) is not examined" in by_id["SC.L2-3.13.11"].source
    assert {"Appendix A.2", "Appendix A.4"} <= set(by_id)


@pytest.mark.parametrize(("name", "message"), [
    ("waiting-fw", "NOT verified against its primary document"), ("bogus", "unknown framework 'bogus'"),
])
def test_a_pending_or_unknown_framework_is_an_error_not_a_label_in_evidence(tree, tmp_path, capsys, name, message,
                                                                           monkeypatch):
    monkeypatch.setitem(frameworks.PENDING_VERIFICATION, "waiting-fw", ())
    with pytest.raises(packs.PackError, match=message):
        cli._attestation_dict(PACK, str(tree), name, None)
    out = tmp_path / "att.json"
    assert cli.main(["attest", str(tree), "--secret", "k.sec", "--framework", name, "-o", str(out)]) == 2
    assert message in capsys.readouterr().err and not out.exists()
    assert cli.main(["dashboard", str(tree), "--build", str(tmp_path / "site"), "--no-open",
                     "--framework", name]) == 2
    assert not (tmp_path / "site").exists()


def test_existing_controls_are_kept():
    assert {"SC-12", "SC-13"} <= {c.control for c in frameworks.CONTROLS["nist-800-53"]}
    assert "3.13.11" in {c.control for c in frameworks.CONTROLS["nist-800-171"]}


def test_no_control_is_listed_twice():
    for key, controls in frameworks.CONTROLS.items():
        ids = [(c.revision, c.control) for c in controls]
        assert len(ids) == len(set(ids)), key


def test_no_offered_row_is_unverified():
    for key, rows in frameworks.CONTROLS.items():
        assert not any("NOT VERIFIED" in c.source for c in rows), key


def test_controls_for_and_migration_sections():
    assert frameworks.controls_for("NIST-800-53 ") == frameworks.CONTROLS["nist-800-53"]
    assert frameworks.controls_for("made-up") is None
    assert frameworks.migration_sections("omb-m-26-15") == frameworks.OMB_M_26_15_SECTIONS
    assert frameworks.migration_sections("nist-800-53") is None and frameworks.migration_sections(None) is None


def test_omb_sections_equal_the_recorded_document():
    doc = (ROOT / "docs" / "standards" / "omb-m-26-15.md").read_text()
    block = doc.split("<!-- sections:start -->")[1].split("<!-- sections:end -->")[0]
    recorded = [re.sub(r"^\d+\.\s+", "", ln).strip() for ln in block.strip().splitlines()]
    assert list(frameworks.OMB_M_26_15_SECTIONS) == recorded and len(recorded) == 9
    quote = doc.split("## Required plan sections, in their order")[1].split("Appendix B, page 1")[0]
    flat = " ".join(quote.replace(">", " ").split())
    for section in recorded:                       # each item is in the verbatim quote, in order
        assert section in flat, section
    assert [flat.index(s) for s in recorded] == sorted(flat.index(s) for s in recorded)


@pytest.fixture
def tree(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "kex.py").write_text("k = x25519.X25519PrivateKey.generate()\n")
    (src / "requirements.txt").write_text("paramiko==3.4.0\n")
    (src / "nginx.conf").write_text("ssl_protocols TLSv1.1 TLSv1.2;\n")
    return src


def _plan(tree, tmp_path, *extra):
    out = tmp_path / "plan"
    assert cli.main(["migrate", str(tree), "-o", str(out), *extra]) == 0
    return (out / "MIGRATION_PLAN.md").read_text()


def test_migrate_omb_plan_has_the_sections_in_order(tree, tmp_path):
    plan = _plan(tree, tmp_path, "--framework", "omb-m-26-15")
    headings = [ln[3:] for ln in plan.splitlines() if ln.startswith("## ")]
    assert headings == list(frameworks.OMB_M_26_15_SECTIONS)
    assert plan.count(UNFILLED) >= 4
    assert "OMB Memorandum M-26-15" in plan and "Appendix B" in plan


def test_migrate_omb_plan_fills_the_inventory_section_from_the_scan(tree, tmp_path):
    plan = _plan(tree, tmp_path, "--framework", "omb-m-26-15")
    inventory = plan.split("## The methodologies and automated tools used for the cryptographic inventory")[1]
    inventory = inventory.split("\n## ")[0]
    assert UNFILLED not in inventory
    assert "asclepius" in inventory and "pq-readiness" in inventory and "sha256:" in inventory
    assert "source patterns" in inventory and "NOT covered" in inventory
    prio = plan.split("## A system prioritization strategy with risk-based justification")[1].split("\n## ")[0]
    assert "exposure" in prio and "kex.py" in prio and "The owner must add" in prio
    third = plan.split("## A third-party coordination plan")[1].split("\n## ")[0]
    assert "paramiko" in third
    tls = plan.split("TLS 1.3 support deadline established by this memorandum")[1].split("\n## ")[0]
    assert "January 2, 2030" in tls and "nginx.conf" in tls


def test_migrate_omb_plan_on_a_clean_tree_says_what_it_found(tmp_path):
    src = tmp_path / "clean"
    src.mkdir()
    (src / "a.txt").write_text("hello\n")
    plan = _plan(src, tmp_path, "--framework", "omb-m-26-15")
    assert [ln[3:] for ln in plan.splitlines() if ln.startswith("## ")] == list(frameworks.OMB_M_26_15_SECTIONS)
    assert "No actionable finding" in plan


def test_migrate_without_framework_is_unchanged(tree, tmp_path):
    plan = _plan(tree, tmp_path)
    headings = [ln[3:] for ln in plan.splitlines() if ln.startswith("## ")]
    assert headings[:4] == ["Exposure inputs", "Summary", "Work by kind of change", "Migration order"]
    assert UNFILLED not in plan


def test_migrate_with_an_unknown_or_sectionless_framework_exits_2(tree, tmp_path, capsys):
    assert cli.main(["migrate", str(tree), "-o", str(tmp_path / "p1"), "--framework", "made-up"]) == 2
    assert "no plan format" in capsys.readouterr().err
    assert cli.main(["migrate", str(tree), "-o", str(tmp_path / "p2"), "--framework", "nist-800-53"]) == 2
    assert not (tmp_path / "p1").exists() and not (tmp_path / "p2").exists()


def test_attestation_controls_carry_revision_and_source(tree):
    att = cli._attestation_dict(PACK, str(tree), "nist-800-53", None)
    assert att["framework"] == "nist-800-53"
    row = next(c for c in att["controls"] if c["control"] == "SC-13")
    assert set(row) == {"framework", "control", "statement", "revision", "title", "source"}
    assert row["revision"] == "r5" and row["title"] == "Cryptographic Protection" == row["statement"]
    assert "NIST SP 800-53" in row["source"]
    omb = cli._attestation_dict(PACK, str(tree), "omb-m-26-15", None)
    assert omb["controls"] and omb["plan_sections"] == list(frameworks.OMB_M_26_15_SECTIONS)


def test_mitigation_targets_state_the_ir_8547_dates(tree, tmp_path):
    assert (mitigation.DEPRECATED_AFTER, mitigation.DISALLOWED_AFTER) == (2030, 2035)
    rsa = mitigation.mitigation_for("RSA")
    assert "deprecated after 2030" in rsa.transition and "disallowed after 2035" in rsa.transition
    assert "NIST IR 8547" in rsa.transition
    assert mitigation.mitigation_for("MD5").transition == ""
    readme = (ROOT / "docs" / "standards" / "README.md").read_text()
    assert "2030: deprecation" in readme and "2035: disallowance" in readme
    assert "deprecated after 2030" in _plan(tree, tmp_path)


def test_framework_choices_in_help_come_from_the_table(capsys):
    with pytest.raises(SystemExit):
        cli.main(["attest", "--help"])
    out = capsys.readouterr().out
    for key in frameworks.CONTROLS:
        assert key in out
    assert json.dumps(sorted(frameworks.CONTROLS))    # keys are plain strings


def test_the_tui_and_the_dashboard_show_the_revision_beside_the_control_id():
    from asclepius import tui

    assert 'ctl.get("revision", "")' in Path(tui.__file__).read_text()
    assert "ctl.revision" in web_source()


def test_no_screen_plan_or_help_text_calls_the_pq_share_cnsa():
    """CNSA 2.0 approves ML-KEM-1024 and ML-DSA-87 only, and says that SLH-DSA is not part of it
    (docs/standards/cnsa-2.0-faq.md). The tool's PQ-safe share counts ML-KEM-768, ML-DSA-65, SLH-DSA
    and hybrids too, so no screen, plan or help text may call that share, a target or a deadline
    "CNSA 2.0". The name is used only in the control list of `--framework cnsa-2.0` and in the
    report-only profile (`--profile cnsa-2.0`: profiles.py and web/profile.js), which reads each
    finding against the table itself."""
    assert "not part of CNSA" in (ROOT / "docs" / "standards" / "cnsa-2.0-faq.md").read_text()
    src = Path(cli.__file__).parent
    for name in ("cli.py", "migrate.py", "tui.py", "mitigation.py", "engine.py", "web/README.md"):
        text = (src / name).read_text()
        assert "CNSA" not in text.upper().replace("CNSA_TARGET", ""), name
    assert "CNSA" not in web_source(exclude=("profile.js",)).upper(), "web/*.js, web/*.html"


def test_examples_use_a_framework_that_attaches_controls(tree, tmp_path, capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    assert "--framework nist-800-53" in capsys.readouterr().out
    assert "--framework nist-800-53" in _plan(tree, tmp_path)
