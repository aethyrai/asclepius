"""`asc migrate` builds the plan ONCE as data and writes it as migration.json (issue #28).

MIGRATION_PLAN.md and the scaffold files are rendered from that data. migration.json is an output of
the tool, so each own-output rule holds for it: an exact schema, no free text, no key material."""
import copy
import json

import pytest

from asclepius import cli, frameworks, migrate, mitigation, ownreports, packs, risk

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
RSA = "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
FRAMEWORKS = (None, "omb-m-26-15")


@pytest.fixture
def tree(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text(RSA + "h = hashlib.md5(b'x')\n")
    (src / "kex.go").write_text('priv, _ := ecdh.P256().GenerateKey(rand.Reader)\n')
    (src / "requirements.txt").write_text("paramiko==3.4.0\n")
    (src / "nginx.conf").write_text("ssl_ciphers ECDHE-RSA-AES256-SHA;\n")
    return src


def _migrate(src, out, framework=None, extra=()):
    args = ["migrate", str(src), "-o", str(out), "--force", *extra]
    assert cli.main(args + (["--framework", framework] if framework else [])) == 0
    return json.loads((out / "migration.json").read_text())


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_markdown_is_rendered_from_the_data(tree, tmp_path, framework):
    data = _migrate(tree, tmp_path / "out", framework)
    assert migrate.render_markdown(data) == (tmp_path / "out" / "MIGRATION_PLAN.md").read_text()
    assert data["type"] == "pq-migration-plan" and data["framework"] == framework
    assert {p["family"] for p in data["primitives"]} <= set(mitigation.FAMILIES) and len(data["primitives"]) >= 3
    assert set(data["primitives"][0]) == {"family", "exposure", "locations", "fix_types", "languages", "target",
                                          "recommendation"}


def test_the_scaffold_files_are_rendered_from_the_samples(tree, tmp_path):
    data = _migrate(tree, tmp_path / "out")
    assert [s["language"] for s in data["samples"]] == ["go", "python"]
    for s in data["samples"]:
        assert set(s) == {"language", "library", "install", "manifest", "file", "code"}
        assert s["code"] == migrate.scaffold_for(s["language"])
        assert (tmp_path / "out" / "scaffold" / s["file"]).read_text() == s["code"]
    deps = (tmp_path / "out" / "scaffold" / "DEPENDENCIES.md").read_text()
    assert deps == migrate.render_dependencies(data)


def test_omb_titles_equal_frameworks_sections(tree, tmp_path):
    data = _migrate(tree, tmp_path / "out", "omb-m-26-15")
    assert tuple(s["title"] for s in data["sections"]) == frameworks.OMB_M_26_15_SECTIONS
    assert [s["filled"] for s in data["sections"]] == [True, False, True, True, False, True, False, False, False]
    assert frameworks.UNFILLED in data["sections"][1]["text"]
    assert _migrate(tree, tmp_path / "plain")["sections"] == []


def test_migration_json_strings_are_closed(tree, tmp_path):
    data = _migrate(tree, tmp_path / "out", "omb-m-26-15")
    assert ownreports.report_kind(data) == "migration"
    for p in data["primitives"]:
        m = mitigation.FAMILIES[p["family"]]
        assert p["recommendation"]["summary"] == m.summary and p["recommendation"]["steps"] == list(m.steps)
        assert [u["pq_target"] for u in p["target"]] == [u.pq_target for u in m.usages]
    assert data["exposure_summary"] == risk.summary_from_inputs(data["risk_inputs"])
    hostile = "rsa.generate_private_key(public_exponent=65537, key_size=2048)"

    def mutated(change):
        doc = copy.deepcopy(data)
        change(doc)
        return doc

    changes = [
        lambda d: d["primitives"][0]["recommendation"].__setitem__("summary", hostile),
        lambda d: d["primitives"][0]["recommendation"]["steps"].append(hostile),
        lambda d: d["primitives"][0]["target"][0].__setitem__("classical", hostile),
        lambda d: d["primitives"][0].__setitem__("family", hostile),
        lambda d: d["primitives"][0]["locations"].append(hostile),
        lambda d: d["primitives"][0]["languages"].append(hostile),
        lambda d: d["samples"][0].__setitem__("code", hostile),
        lambda d: d["samples"][0].__setitem__("library", hostile),
        lambda d: d["sections"][0].__setitem__("text", hostile),
        lambda d: d["sections"][0].__setitem__("title", hostile),
        lambda d: d["dependencies"][0].__setitem__("detail", hostile),
        lambda d: d["tls_settings"][0].__setitem__("detail", hostile),
        lambda d: d.__setitem__("exposure_summary", hostile),
        lambda d: d.__setitem__("path", hostile),
        lambda d: d.__setitem__("version", hostile),
        lambda d: d.__setitem__("framework", hostile),
        lambda d: d.__setitem__("note", hostile),
        lambda d: d["inventory"].__setitem__("pack_id", hostile),
        lambda d: d["inventory"]["scans"].append(hostile),
        lambda d: d["risk_inputs"].__setitem__("meaning", hostile),
        lambda d: d.__setitem__("primitives", hostile),
        lambda d: d.__setitem__("mentions", "many"),
        lambda d: d["primitives"].append(7),
        lambda d: d.__setitem__("samples", []),
        lambda d: d["counts"].__setitem__("actionable", 99),
        # a score that the stated inputs do not give (review U1)
        lambda d: d["primitives"][0]["exposure"].__setitem__("exposure_years", -99),
        lambda d: d["primitives"][0]["exposure"].__setitem__("exposure_years", None),
        lambda d: d["risk_inputs"].__setitem__("scan_year", 1999),
    ]
    for i, change in enumerate(changes):
        assert ownreports.report_kind(mutated(change)) is None, i
    assert ownreports.report_kind({"type": "pq-migration-plan"}) is None


def test_migration_json_is_own_output_and_out_of_the_digest(tree, capsys):
    before = cli._attestation_dict(PACK, str(tree), None, None)
    data = _migrate(tree, tree / "asclepius-migration")
    capsys.readouterr()
    assert cli.main(["pq-scan", str(tree), "--format", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    skipped = {p[len(str(tree.resolve())) + 1:] for p in out["coverage"]["own_reports_skipped"]["sample"]}
    assert "asclepius-migration/migration.json" in skipped
    assert not any("asclepius-migration" in f["location"] for f in out["findings"])
    first = cli._attestation_dict(PACK, str(tree), None, None)
    second = cli._attestation_dict(PACK, str(tree), None, None)
    assert first["subject"]["content_digest"] == second["subject"]["content_digest"] \
        == before["subject"]["content_digest"]
    assert first["findings"] == before["findings"] and first["summary"] == before["summary"]
    assert all(loc.startswith(str(tree.resolve())) for p in data["primitives"] for loc in p["locations"])


def test_a_migration_json_of_another_tree_is_scanned(tree, tmp_path, capsys):
    _migrate(tree, tmp_path / "out")
    other = tmp_path / "other"
    other.mkdir()
    (other / "migration.json").write_text((tmp_path / "out" / "migration.json").read_text())
    assert ownreports.own_report_files(str(other)) == []


def test_migration_json_has_no_key_material(tree, tmp_path):
    for framework in FRAMEWORKS:
        _migrate(tree, tmp_path / "out", framework)
        text = (tmp_path / "out" / "migration.json").read_text()
        assert "-----BEGIN" not in text and '"kty"' not in text


def test_is_migration_text_still_knows_the_rendered_plan(tree, tmp_path):
    for framework in FRAMEWORKS:
        out = tmp_path / "out"
        _migrate(tree, out, framework)
        assert ownreports._is_migration_text("MIGRATION_PLAN.md", str(out / "MIGRATION_PLAN.md"))
        assert ownreports._is_migration_text("DEPENDENCIES.md", str(out / "scaffold" / "DEPENDENCIES.md"))


def test_a_plan_with_nothing_to_migrate(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "ok.py").write_text("x = 1\n")
    for framework in FRAMEWORKS:
        data = _migrate(src, tmp_path / "out", framework)
        assert data["primitives"] == [] and data["samples"] == [] and data["counts"]["actionable"] == 0
        assert migrate.render_markdown(data) == (tmp_path / "out" / "MIGRATION_PLAN.md").read_text()
        assert ownreports.report_kind(data) == "migration"
        assert not (tmp_path / "out" / "scaffold").exists()


def test_plan_data_is_the_interface_of_the_page(tree):
    findings = cli._pq_scan(PACK, str(tree))[0]
    data = migrate.plan_data(str(tree), "0.2.0", findings, risk.Scorer(), None, None)
    assert set(data) == {"tool", "type", "version", "path", "framework", "risk_inputs", "exposure_summary",
                         "counts", "languages", "primitives", "dependencies", "tls_settings", "inventory",
                         "sections", "samples", "profile"}
    assert data["inventory"] is None and data["profile"] is None
    assert data["counts"]["families"] == len(data["primitives"])
    assert set(data["primitives"][0]["recommendation"]) == {"summary", "extra", "transition", "steps", "libraries"}
    assert migrate.plan_data(str(tree), "0.2.0", findings, risk.Scorer(), "omb-m-26-15", None)["sections"] == []


def test_dashboard_build_writes_migration_json(tree, tmp_path):
    built = tmp_path / "site"
    man = cli._build_web_pack(built, scan_path=str(tree), pack=PACK, secret=None, public=None,
                              framework="omb-m-26-15")
    data = json.loads((built / "migration.json").read_text())
    assert ownreports.report_kind(data) == "migration" and data["framework"] == "omb-m-26-15"
    assert data["inventory"]["pack_id"] == "pq-readiness" and man["migration"] is True
    assert len(data["sections"]) == 9
    plain = tmp_path / "plain"
    cli._build_web_pack(plain, scan_path=None, pack=None, secret=None, public=None, framework=None)
    assert not (plain / "migration.json").exists()


def test_a_score_from_an_override_of_the_policy_is_accepted(tree, tmp_path):
    pol = tmp_path / "p.yml"
    pol.write_text("risk: {data_lifetime_years: 7, overrides: [{path: '*.go', data_lifetime_years: 30}]}\n")
    data = _migrate(tree, tmp_path / "out", extra=("--policy", str(pol)))
    years = {p["exposure"]["exposure_years"] for p in data["primitives"]}
    assert len(years - {None}) >= 2 and ownreports.report_kind(data) == "migration"
    weak = [p for p in data["primitives"] if p["exposure"]["exposure_years"] is None]
    assert weak and all(p["exposure"]["role"] == "unknown" for p in weak)
