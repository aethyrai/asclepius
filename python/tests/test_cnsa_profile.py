"""`--profile cnsa-2.0`: a report-only reading of the findings against the CNSA 2.0 algorithm table.

The table is the one of the NSA CNSA 2.0 FAQ Ver. 2.2 (docs/standards/cnsa-2.0-faq.md): ML-KEM-1024,
ML-DSA-87, AES-256, SHA-384 or SHA-512, and LMS or XMSS for software and firmware signing. SLH-DSA is
not part of CNSA. The tool reports ML-KEM-768 and ML-DSA-65 as quantum-safe; the profile says that
CNSA 2.0 does not approve them. A profile never changes a category, an exit code or quantum_ready.
"""
import json

import pytest

from asclepius import cli, migrate, ownreports, packs, profiles
from asclepius.engine import Finding

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))


def _f(category, detail, location="app/x.py:1"):
    return Finding("codebase", category, detail, location)


@pytest.mark.parametrize(("finding", "want"), [
    (_f("quantum-vulnerable", "RSA (Shor-breakable) — use ML-KEM"), "not-approved"),
    (_f("quantum-weakened", "AES-128 — Grover-weakened; use AES-256"), "not-approved"),
    (_f("quantum-safe", "X.509 certificate ML-DSA-87 — post-quantum (FIPS 204); migration-ready", "c.crt"),
     "approved"),
    (_f("quantum-safe", "X.509 certificate ML-DSA-65 — post-quantum (FIPS 204); migration-ready", "c.crt"),
     "not-approved"),
    (_f("quantum-safe", "TLS: MLKEM1024 in ssl_ecdh_curve", "nginx.conf:1"), "approved"),
    (_f("quantum-safe", "TLS: X25519MLKEM768 in ssl_ecdh_curve", "nginx.conf:1"), "not-approved"),
    (_f("quantum-safe", "TLS: SecP384r1MLKEM1024 in ssl_ecdh_curve", "nginx.conf:1"), "unknown"),
    (_f("quantum-safe", "SSH: mlkem1024nistp384-sha384 in KexAlgorithms", "sshd_config:1"), "unknown"),
    (_f("quantum-safe", "Stateful hash-based signatures (LMS/HSS, XMSS — SP 800-208)"), "limited"),
    (_f("quantum-safe", "SLH-DSA (FIPS 205) — post-quantum"), "not-approved"),
    (_f("quantum-safe", "ML-KEM (FIPS 203) — post-quantum key encapsulation"), "unknown"),
])
def test_the_status_of_a_finding_follows_the_recorded_table(finding, want):
    assert profiles.cnsa_status(finding) == want


def test_a_dependency_has_no_status():
    dep = Finding("codebase", "quantum-dependency", "cryptography (pypi) provides RSA", "requirements.txt:1",
                  ecosystem="pypi")
    assert profiles.cnsa_status(dep) is None


def test_the_profile_block_counts_and_names_its_source():
    block = profiles.block(profiles.CNSA, [
        _f("quantum-vulnerable", "RSA (Shor-breakable) — use ML-KEM"),
        _f("quantum-safe", "TLS: MLKEM1024 in ssl_ecdh_curve", "n.conf:1"),
        _f("quantum-safe", "TLS: X25519MLKEM768 in ssl_ecdh_curve", "n.conf:1"),
    ])
    assert block == {"name": "cnsa-2.0", "approved": 1, "limited": 0, "not_approved": 2, "unknown": 0,
                     "source": profiles.SOURCE, "note": profiles.NOTE, "dates": profiles.DATES}
    assert "docs/standards/cnsa-2.0-faq.md" in profiles.SOURCE
    assert "does not change" in profiles.NOTE


def _tree(tmp_path):
    (tmp_path / "app.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n"
                                     "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    (tmp_path / "nginx.conf").write_text("ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:MLKEM1024;\n")
    return tmp_path


def test_pq_scan_json_states_each_status_and_the_block(tmp_path, capsys):
    _tree(tmp_path)
    assert cli.main(["pq-scan", str(tmp_path), "--format", "json", "--profile", "cnsa-2.0"]) == 0
    out = json.loads(capsys.readouterr().out)
    by_name = {f["detail"]: f.get("cnsa") for f in out["findings"]}
    assert by_name["TLS: MLKEM1024 in ssl_ecdh_curve"] == "approved"
    assert by_name["TLS: X25519MLKEM768 in ssl_ecdh_curve"] == "not-approved"
    assert out["profile"]["name"] == "cnsa-2.0" and out["profile"]["approved"] == 1
    ctx = ownreports.Context(ownreports._bundled_context().known_details, ownreports._bundled_context().rules,
                             root=str(tmp_path.resolve()))
    assert ownreports.report_kind(out, ctx) == "result"


def test_without_the_profile_nothing_changes(tmp_path, capsys):
    _tree(tmp_path)
    cli.main(["pq-scan", str(tmp_path), "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    assert "profile" not in out and all("cnsa" not in f for f in out["findings"])


def test_the_profile_never_changes_the_gate(tmp_path, capsys):
    _tree(tmp_path)
    plain = cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable"])
    profiled = cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable", "--profile", "cnsa-2.0"])
    assert plain == profiled == 1
    (tmp_path / "app.py").unlink()
    assert cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable", "--profile", "cnsa-2.0"]) == 0


def test_text_and_sarif_state_the_profile(tmp_path, capsys):
    _tree(tmp_path)
    cli.main(["pq-scan", str(tmp_path), "--profile", "cnsa-2.0"])
    text = capsys.readouterr().out
    assert "[CNSA 2.0: not approved]" in text and "[CNSA 2.0: approved]" in text
    assert "CNSA 2.0 profile (report only): 1 approved" in text
    cli.main(["pq-scan", str(tmp_path), "--format", "sarif", "--profile", "cnsa-2.0"])
    sarif = json.loads(capsys.readouterr().out)
    assert {r["properties"].get("cnsa") for r in sarif["runs"][0]["results"]} >= {"approved", "not-approved"}


def test_an_unknown_profile_is_refused(tmp_path, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["pq-scan", str(tmp_path), "--profile", "cnsa-9"])
    assert e.value.code == 2


def test_the_signed_attestation_carries_the_block_and_the_same_readiness(tmp_path):
    _tree(tmp_path)
    plain = cli._attestation_dict(PACK, str(tmp_path), None, None)
    att = cli._attestation_dict(PACK, str(tmp_path), None, None, profile="cnsa-2.0")
    assert att["profile"]["name"] == "cnsa-2.0" and att["profile"]["approved"] == 1
    assert att["quantum_ready"] == plain["quantum_ready"]
    assert {f.get("cnsa") for f in att["findings"]} >= {"approved", "not-approved"}


def test_the_migration_plan_names_the_cnsa_parameter_sets(tmp_path):
    _tree(tmp_path)
    findings = cli._pq_findings(PACK, str(tmp_path))
    data = migrate.plan_data(str(tmp_path), "0", findings, profile="cnsa-2.0")
    assert data["profile"]["name"] == "cnsa-2.0"
    md = migrate.render_markdown(data)
    assert "## CNSA 2.0 profile (report only)" in md
    for want in ("ML-KEM-1024", "ML-DSA-87", "AES-256", "SHA-384 or SHA-512", "LMS or XMSS"):
        assert want in md
    assert migrate.complete(migrate.core_of(data)) == data
    plain = migrate.plan_data(str(tmp_path), "0", findings)
    assert plain["profile"] is None and "CNSA" not in migrate.render_markdown(plain)


def test_the_dashboard_build_carries_the_profile(tmp_path):
    tree = _tree(tmp_path / "t") if (tmp_path / "t").mkdir() is None else None
    out = tmp_path / "site"
    assert cli.main(["dashboard", str(tree), "--build", str(out), "--no-open", "--profile", "cnsa-2.0"]) == 0
    assert json.loads((out / "results.json").read_text())["profile"]["name"] == "cnsa-2.0"
    assert json.loads((out / "migration.json").read_text())["profile"]["name"] == "cnsa-2.0"


# ---- the dates of the FAQ Ver. 2.2, page 17 (docs/standards/cnsa-2.0-faq.md) ----
def test_the_dates_are_the_four_of_page_17_and_each_is_quoted_in_the_record():
    from pathlib import Path
    assert [d["date"] for d in profiles.DATES] == ["2027-01-01", "2030-12-31", "2031-12-31", "2035"]
    record = (Path(__file__).resolve().parents[2] / "docs" / "standards" / "cnsa-2.0-faq.md").read_text()
    for quote in ("CNSSP 15 states that by January 1, 2027, CNSA 2.0 algorithms will be required in all new "
                  "acquisitions for NSS",
                  "By December 31, 2030, all NSS equipment and services that cannot support CNSA 2.0 must be "
                  "phased out unless otherwise granted an exception.",
                  "By December 31, 2031, CNSA 2.0 algorithms are mandated for use, unless otherwise noted, to "
                  "achieve full QR for NSS.",
                  "NSA intends that all NSS will be quantum-resistant well ahead of the 2035 goal outlined in NSM-10."):
        assert quote in record, quote
    assert "page 17" in profiles.SOURCE


def test_the_block_and_the_plan_state_the_dates(tmp_path, capsys):
    _tree(tmp_path)
    cli.main(["pq-scan", str(tmp_path), "--format", "json", "--profile", "cnsa-2.0"])
    out = json.loads(capsys.readouterr().out)
    assert out["profile"]["dates"] == profiles.DATES
    data = migrate.plan_data(str(tmp_path), "0", cli._pq_findings(PACK, str(tmp_path)), profile="cnsa-2.0")
    md = migrate.render_markdown(data)
    assert "| 2030-12-31 |" in md and "| 2035 |" in md
    cli.main(["pq-scan", str(tmp_path), "--profile", "cnsa-2.0"])
    assert "CNSA 2.0 dates: 2027-01-01" in capsys.readouterr().out


def test_a_forged_date_in_a_report_is_not_own_output(tmp_path, capsys):
    _tree(tmp_path)
    cli.main(["pq-scan", str(tmp_path), "--format", "json", "--profile", "cnsa-2.0"])
    out = json.loads(capsys.readouterr().out)
    out["profile"]["dates"][0]["text"] = "rsa.generate_private_key is fine"
    ctx = ownreports.Context(ownreports._bundled_context().known_details, ownreports._bundled_context().rules,
                             root=str(tmp_path.resolve()))
    assert ownreports.report_kind(out, ctx) is None
