"""Infrastructure as code is live use, not a mention.

Before the `infra` tier a Terraform file (`.tf`) was `data` and a Kubernetes manifest was `config`:
the dashboard hid both as "mentions in documents, tests and configuration". A key that Terraform
creates or a certificate that cert-manager issues is a thing to migrate.

The table in fixtures/relevance-table.json is shared with the dashboard test (model.test.mjs), so the
Python rule and its JavaScript mirror cannot drift apart.
"""
import json
from pathlib import Path

import pytest

from asclepius import cli, engine, migrate, ownreports

TABLE = json.loads((Path(__file__).parent / "fixtures" / "relevance-table.json").read_text())["rows"]


@pytest.mark.parametrize("location, detail, tier", TABLE)
def test_the_shared_relevance_table(location, detail, tier):
    assert engine.finding_relevance(location, detail) == tier


def test_infra_is_actionable():
    assert "infra" in engine.ACTIONABLE_RELEVANCE


def test_an_infra_finding_is_in_the_migration_plan():
    f = engine.Finding("codebase", "quantum-vulnerable", "Elliptic-curve crypto", location="tf/main.tf:6")
    assert migrate._actionable(f)


def test_a_scan_result_with_an_infra_finding_passes_the_exact_schema(tmp_path, capsys):
    (tmp_path / "tf").mkdir()
    (tmp_path / "tf" / "main.tf").write_text(
        'resource "aws_acm_certificate" "w" {\n  key_algorithm = "EC_prime256v1"\n}\n')
    assert cli.main(["pq-scan", str(tmp_path), "--format", "json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert {f["relevance"] for f in doc["findings"]} == {"infra"}
    assert ownreports.is_own_report(doc)
