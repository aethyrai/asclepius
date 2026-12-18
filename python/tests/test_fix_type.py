"""Each finding states its fix type: the kind of work that removes it.

A team plans the work by kind: a settings change ships with a deploy, a certificate needs a re-issue,
code needs a release, a library needs an upgrade. The type comes from what the scan saw, never from a
guess at the code: `config`, `reissue`, `code` or `upgrade`.
"""
import json

import pytest

from asclepius import cli, engine, migrate, ownreports, packs, report
from asclepius.engine import Finding

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))


@pytest.mark.parametrize(("finding", "want"), [
    (Finding("codebase", "quantum-vulnerable", "RSA (Shor-breakable) — use ML-KEM", "app/main.py:3"), "code"),
    (Finding("codebase", "quantum-vulnerable", "TLS: ECDHE in ssl_ciphers", "etc/nginx.conf:9"), "config"),
    (Finding("codebase", "quantum-vulnerable", "Terraform TLS key", "infra/main.tf:2"), "config"),
    (Finding("codebase", "quantum-vulnerable", "RSA key in a values file", "deploy/values.yaml:4"), "config"),
    (Finding("certs", "quantum-vulnerable", "X.509 certificate RSA-2048 — Shor-breakable", "tls/a.crt"),
     "reissue"),
    (Finding("certs", "quantum-vulnerable", "private key RSA-2048 — x (embedded in a text file)", ".env:1"),
     "reissue"),
    (Finding("codebase", "quantum-dependency", "cryptography (pypi) provides RSA", "requirements.txt:1",
             ecosystem="pypi"), "upgrade"),
])
def test_the_fix_type_follows_what_the_scan_saw(finding, want):
    assert engine.fix_type(finding) == want


def test_only_findings_to_fix_have_a_fix_type():
    safe = Finding("codebase", "quantum-safe", "ML-KEM (FIPS 203)", "app/kem.py:1")
    assert engine.fix_type(safe) is None


def _tree(tmp_path):
    (tmp_path / "app.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n"
                                     "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    (tmp_path / "nginx.conf").write_text("ssl_ecdh_curve X25519:prime256v1;\n")
    (tmp_path / "requirements.txt").write_text("cryptography==44.0.0\n")
    return tmp_path


def test_the_json_result_and_sarif_state_the_fix_type(tmp_path, capsys):
    _tree(tmp_path)
    cli.main(["pq-scan", str(tmp_path), "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    kinds = {f["location"].rsplit("/", 1)[-1].split(":")[0]: f.get("fix_type") for f in out["findings"]}
    assert kinds == {"app.py": "code", "nginx.conf": "config", "requirements.txt": "upgrade"}
    cli.main(["pq-scan", str(tmp_path), "--format", "sarif"])
    sarif = json.loads(capsys.readouterr().out)
    assert {r["properties"]["fix_type"] for r in sarif["runs"][0]["results"]} == {"code", "config", "upgrade"}


def test_the_migration_plan_counts_the_work_by_fix_type(tmp_path):
    _tree(tmp_path)
    findings = cli._pq_findings(PACK, str(tmp_path))
    data = migrate.plan_data(str(tmp_path), "0", findings)
    by_family = {p["family"]: p["fix_types"] for p in data["primitives"]}
    assert all(sum(v.values()) == len(p["locations"]) for p, v in zip(data["primitives"], by_family.values()))
    assert data["counts"]["fix_types"] == {"code": 1, "config": 2}
    md = migrate.render_markdown(data)
    assert "## Work by kind of change" in md
    assert "| Change a setting | 2 |" in md and "| Change code | 1 |" in md
    assert "Kind of change:" in md
    # the plan is still the tool's own output: the core holds the counts, the rest is derived
    assert migrate.complete(migrate.core_of(data)) == data


def test_a_plan_with_a_forged_fix_type_count_is_not_own_output(tmp_path):
    _tree(tmp_path)
    data = migrate.plan_data(str(tmp_path), "0", cli._pq_findings(PACK, str(tmp_path)))
    ctx = ownreports.Context(ownreports._bundled_context().known_details, ownreports._bundled_context().rules,
                             root=str(tmp_path.resolve()))
    forged = json.loads(json.dumps(data))
    forged["primitives"][0]["fix_types"] = {"rewrite": 1}
    assert ownreports.report_kind(forged, ctx) is None


def test_the_fix_type_labels_are_plain_words():
    assert report.FIX_TYPE_LABELS == {"config": "Change a setting", "reissue": "Re-issue a certificate or key",
                                      "code": "Change code", "upgrade": "Upgrade a library"}


def test_the_dashboard_uses_the_same_words():
    from pathlib import Path
    model = (Path(engine.__file__).parent / "web" / "model.js").read_text()
    for kind, label in report.FIX_TYPE_LABELS.items():
        assert f'{kind}: "{label.lower()}"' in model
