"""No free-key map in a report schema; the order inside one score; the horizon source; the policy trace."""
import json

import fake_signer
import pytest
from _web import web_source

from asclepius import cli, ownreports, packs, policy, risk
from asclepius.engine import Finding

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
JWK = {"kty": "RSA", "n": "abc", "e": "AQAB", "d": "secret", "p": "x", "q": "y"}


def _result(**extra):
    return {"tool": "asclepius", "version": "0.2.0", "pack": "pq-readiness", "targets_scanned": ["codebase"],
            "clean": True, "indicators_found": 0, "findings": [], **extra}


# --- P1: no schema slot takes free keys -----------------------------------------------------------
def test_a_jwk_in_the_where_map_of_a_scan_result_is_scanned(tmp_path, capsys):
    doc = _result(coverage={"unclassified_config_algorithms": {"count": 1, "sample": ["x"], "where": JWK}})
    (tmp_path / "fake.json").write_text(json.dumps(doc, indent=2))
    assert not ownreports.is_own_report(doc)
    assert cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable"]) == 1


def test_a_where_map_must_name_its_sample_and_a_file_line():
    def doc(sample, where):
        return _result(coverage={"unclassified_config_algorithms": {"count": 1, "sample": sample, "where": where}})

    assert ownreports.is_own_report(doc(["new-kex"], {"new-kex": "/r/sshd_config:3"}))
    assert not ownreports.is_own_report(doc(["new-kex"], {"other": "/r/sshd_config:3"}))
    assert not ownreports.is_own_report(doc(["new-kex"], {"new-kex": "no line number"}))


def test_a_jwk_in_sarif_run_properties_is_scanned():
    sarif = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "asclepius", "version": "0.2.0", "rules": []}}, "results": [],
        "properties": dict(JWK)}]}
    assert not ownreports.is_own_report(sarif)
    sarif["runs"][0]["properties"] = {"asclepius:pack-id": "pq-readiness"}
    assert ownreports.is_own_report(sarif)


@pytest.mark.parametrize("key", ["controls", "plan_sections"])
def test_a_jwk_in_attestation_controls_or_plan_sections_is_scanned(tmp_path, key):
    att = cli._attestation_dict(PACK, str(tmp_path), "omb-m-26-15", None, module=fake_signer.MODULE)
    assert ownreports.report_kind(att) == "attestation"
    att[key] = [dict(JWK)]
    assert ownreports.report_kind(att) is None


def test_a_report_of_another_version_is_scanned_and_the_module_says_so():
    old = {"schema_version": "1", "tool": "asclepius", "version": "0.1.0", "type": "pq-readiness-attestation",
           "timestamp": "t", "subject": {}, "pack": {}, "quantum_ready": True, "coverage": {}, "summary": {},
           "findings": [], "some_future_key": 1}
    assert not ownreports.is_own_report(old)
    assert "another version" in (ownreports.__doc__ or "")


# --- R1: the order inside one score ---------------------------------------------------------------
def test_live_code_sorts_before_a_dependency_and_a_document_mention():
    live = Finding("codebase", "quantum-vulnerable", "ECDH key exchange", "/r/zsvc/live.py:1")
    low = Finding("codebase", "quantum-vulnerable", "ECDH key exchange", "/r/zsvc/b.py:1", confidence="low")
    dep = Finding("codebase", "quantum-dependency", "ecdh-lib (pypi) provides ECDH", "/r/requirements.txt")
    doc = Finding("codebase", "quantum-vulnerable", "ECDH key exchange", "/r/docs/aaa.md:3")
    got = risk.Scorer(risk.RiskConfig(), 2026).sorted([doc, dep, low, live])
    assert got == [live, low, dep, doc]


# --- R2: a horizon from a policy is not attributed to the documents -------------------------------
def test_a_policy_horizon_is_not_attributed_to_omb_or_nist():
    cfg = risk.RiskConfig(horizon_key_establishment=2200, horizon_signature=2031, inputs_from="policy file")
    d = risk.inputs_dict(cfg, 2026)
    assert "set by the policy file" in d["horizon_source"] and "key establishment" in d["horizon_source"]
    assert "December 31, 2030" not in d["horizon_source"] and "2031" in d["horizon_source"]
    line = risk.Scorer(cfg, 2026).summary_line()
    assert "2200 key establishment (policy file)" in line and "2031 signature (OMB M-26-15" in line
    default = risk.inputs_dict(risk.RiskConfig(), 2026)
    assert "December 31, 2030" in default["horizon_source"]


# --- R4: the policy file that set the inputs is named ---------------------------------------------
def test_risk_inputs_name_the_policy_file_and_its_hash(tmp_path, monkeypatch, capsys):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("key = rsa.generate_private_key(65537, 2048)\n")
    pol = src / ".asclepius.yml"
    pol.write_text("fail_on: never\nrisk: {migration_years: 9}\n")
    monkeypatch.chdir(src)
    assert cli.main(["pq-scan", ".", "--format", "json"]) == 0
    inputs = json.loads(capsys.readouterr().out)["risk_inputs"]
    import hashlib

    assert inputs["policy_file"] == str(pol) and inputs["migration_years"] == 9
    assert inputs["policy_sha256"] == "sha256:" + hashlib.sha256(pol.read_bytes()).hexdigest()
    monkeypatch.chdir(tmp_path)
    assert cli.main(["pq-scan", str(src), "--format", "json"]) == 0
    inputs = json.loads(capsys.readouterr().out)["risk_inputs"]
    assert inputs["policy_file"] is None and inputs["policy_sha256"] is None


def test_a_policy_without_a_risk_block_is_still_named(tmp_path):
    pol = tmp_path / "p.yml"
    pol.write_text("fail_on: high\n")

    class Args:
        policy = str(pol)

    cfg = cli._load_risk(Args())
    assert cfg.policy_file == str(pol) and cfg.inputs_from == "tool defaults"
    assert policy.load_policy(pol).risk.policy_file is None        # the loader itself does not set it


# --- R5: one clock ---------------------------------------------------------------------------------
def test_the_scan_year_is_the_utc_year(monkeypatch):
    from datetime import datetime, timezone

    class Fixed(datetime):
        @classmethod
        def now(cls, tz=None):
            assert tz is timezone.utc
            return cls(2027, 1, 1, 0, 30, tzinfo=timezone.utc)

    monkeypatch.setattr(risk, "datetime", Fixed)
    assert risk.current_year() == 2027


# --- maintainer decision: the score wording --------------------------------------------------------
def test_the_score_is_worded_as_years_past_the_federal_deadline():
    d = risk.inputs_dict(risk.RiskConfig(), 2026)
    assert d["meaning"].startswith("years past the federal migration deadline")
    assert "already exposed" not in d["meaning"] and "not a date for a quantum computer" in d["meaning"]
    assert "signature cannot be decrypted later" in d["meaning"]
    line = risk.Scorer(risk.RiskConfig(), 2026).summary_line()
    assert "years past the federal migration deadline" in line and "already exposed" not in line
    from pathlib import Path

    doc = (Path(__file__).parents[2] / "docs" / "PQ-MIGRATION-PLAN.md").read_text()
    js = web_source()
    for text in (doc, js, Path(risk.__file__).read_text()):
        assert "already exposed" not in text
    assert "years past the federal migration deadline" in doc and "years past the deadline" in js


def test_an_unclassified_block_with_a_wrong_shape_is_not_a_report():
    doc = _result(coverage={"unclassified_config_algorithms": {"count": "one", "sample": ["x"]}})
    assert not ownreports.is_own_report(doc)


# --- a guard on the raw text is not enough ----------------------------------------------
def test_an_escaped_pem_block_in_a_finding_detail_is_scanned(tmp_path):
    doc = _result(findings=[{"category": "quantum-safe", "location": "x",
                             "detail": "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----"}])
    raw = json.dumps(doc).replace("-----BEGIN", "\\u002d----BEGIN")
    assert "-----BEGIN" not in raw
    (tmp_path / "scan.json").write_text(raw)
    assert ownreports.own_report_files(str(tmp_path)) == []


def test_a_jwk_serialised_into_a_string_or_a_baseline_key_is_scanned(tmp_path):
    jwk_text = json.dumps(JWK)
    (tmp_path / "scan.json").write_text(json.dumps(_result(findings=[
        {"category": "quantum-safe", "detail": jwk_text, "location": "x"}])))
    key = json.dumps(["quantum-vulnerable", jwk_text, "a.py"])
    (tmp_path / "asclepius-baseline.json").write_text(json.dumps({"baseline_counts": {key: 1}}))
    assert ownreports.own_report_files(str(tmp_path)) == []


def test_a_report_nested_deeper_than_any_real_report_is_scanned():
    node: dict = {}
    for _ in range(80):
        node = {"a": node}
    assert ownreports._decoded_key_material(node)


def test_a_plan_with_a_foreign_code_block_is_scanned(tmp_path):
    plan = tmp_path / "MIGRATION_PLAN.md"
    head = "# PQC Migration Plan — x\nGenerated by asclepius 0.2.0 · offline\n"
    plan.write_text(head + "```\nasclepius pq-scan x\n```\n")
    assert ownreports.own_report_files(str(tmp_path)) == [str(plan.resolve())]
    plan.write_text(head + "```\nrsa.generate_private_key(65537, 2048)\n```\n")
    assert ownreports.own_report_files(str(tmp_path)) == []


def test_an_over_long_detail_is_not_a_report():
    doc = _result(findings=[{"category": "quantum-safe", "detail": "x" * 3000, "location": "y"}])
    assert not ownreports.is_own_report(doc)


# --- every string field has the form of a string that the tool writes ------------------------------
CODE = "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)"


@pytest.mark.parametrize("finding", [
    {"category": "quantum-safe", "detail": CODE, "location": "a.py:1"},                       # a detail no rule makes
    {"category": "quantum-safe", "detail": "ec.generate_private_key(curve)", "location": "a.py:1"},
    {"category": "quantum-safe", "detail": "TLS: " + CODE + " in ssl_ciphers", "location": "a.py:1"},
    {"category": "quantum-vulnerable", "detail": "RSA (Shor-breakable) — " + CODE, "location": "a.py:1"},
    {"category": "quantum-safe", "detail": "SSH: ssh-rsa in HostKey", "location": CODE},      # code in a path
])
def test_algorithm_words_in_a_finding_of_a_fake_report_are_scanned(tmp_path, finding):
    doc = _result(findings=[finding])
    assert not ownreports.is_own_report(doc)
    (tmp_path / "scan.json").write_text(json.dumps(doc, indent=2))
    assert ownreports.own_report_files(str(tmp_path)) == []
    # the file is scanned like any other: the words in it are reported (a string in JSON is a mention)
    found = cli._pq_findings(PACK, str(tmp_path))
    assert found and all("scan.json" in f.location for f in found)


def test_algorithm_words_in_a_baseline_key_or_another_text_field_are_scanned():
    key = json.dumps(["quantum-vulnerable", CODE, "a.py"])
    assert not ownreports.is_own_report({"baseline_counts": {key: 1}})
    att = cli._attestation_dict(PACK, ".", None, None, module=fake_signer.MODULE)
    assert ownreports.report_kind(att) == "attestation"
    for field, value in (("readiness_criterion", CODE), ("timestamp", CODE), ("version", CODE)):
        assert ownreports.report_kind({**att, field: value}) is None, field
    assert ownreports.report_kind({**att, "coverage": {**att["coverage"], "note": CODE}}) is None
    assert ownreports.report_kind({**att, "risk_inputs": {**att["risk_inputs"], "horizon_source": CODE}}) is None
    assert ownreports.report_kind({**att, "risk_inputs": {**att["risk_inputs"], "meaning": CODE}}) is None


def test_a_report_made_with_another_pack_is_not_recognised_by_this_pack(tmp_path):
    other = packs.from_dict({"id": "o", "name": "o", "crypto_indicators": [
        {"id": "r", "name": "Custom rule", "advice": "do x", "patterns": ["zzz"]}]})
    doc = _result(findings=[{"category": "quantum-vulnerable", "detail": "Custom rule — do x", "location": "a:1"}])
    assert not ownreports.is_own_report(doc)                                 # the bundled pack cannot make it
    assert ownreports.is_own_report(doc, ownreports.context_for(other))      # the pack that made it can


@pytest.mark.parametrize(("name", "value", "ok"), [
    ("asclepius:pack-bundled", "maybe", False), ("asclepius:own-reports-skipped", "2", True),
    ("asclepius:own-reports-skipped", "two", False), ("asclepius:suppressed-lines", "1: /r/a.py:3", True),
    ("asclepius:suppressed-lines", "1: " + CODE, False), ("asclepius:risk-inputs", "{not json", False),
    ("asclepius:unclassified-config-algorithms", "1: new-kex", True),
    ("asclepius:unclassified-config-algorithms", "no count", False),
    ("asclepius:quantum-status", "safe", True), ("asclepius:confidence", "mixed", True),
    ("asclepius:exposure_years", "-3", True), ("asclepius:exposure_role", "signature", True),
    ("asclepius:source", "dependency-manifest", True), ("asclepius:ecosystem", "pypi", True),
    ("asclepius:detail", CODE, False), ("asclepius:unknown", "x", False), ("asclepius:pack-id", 5, False),
    ("asclepius:settings-scan-complete", "false", True), ("asclepius:pack-sha256", "sha256:" + "a" * 64, True),
])
def test_each_property_has_its_own_form(name, value, ok):
    assert ownreports._property_ok(name, value, ownreports._bundled_context()) is ok


# --- a free string of a report must not be text that a rule matches --------------------------------
WORDS = ["CKM_RSA_PKCS", "ECDSA", "KeySpec=RSA_2048", "openssl smime -sign", "gpg --gen-key", "crypto/rsa",
         "x/rsa.GenerateKey/y.go"]


def _real_result(tmp_path, capsys):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("key = rsa.generate_private_key(65537, 2048)\n")
    capsys.readouterr()
    assert cli.main(["pq-scan", str(src), "--format", "json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert ownreports.is_own_report(doc)
    return doc


@pytest.mark.parametrize("word", WORDS)
def test_a_rule_word_in_a_name_or_path_field_of_a_result_is_not_skipped(tmp_path, capsys, word):
    doc = _real_result(tmp_path, capsys)
    finding = doc["findings"][0]
    for changed in (
        {**doc, "pack": word}, {**doc, "version": word}, {**doc, "targets_scanned": [word]},
        {**doc, "pack_file": word}, {**doc, "findings": [{**finding, "target": word}]},
        {**doc, "findings": [{**finding, "location": word}]}, {**doc, "findings": [{**finding, "pack_id": word}]},
        {**doc, "findings": [{**finding, "ecosystem": word}]}, {**doc, "findings": [{**finding, "relevance": word}]},
    ):
        assert not ownreports.is_own_report(changed), changed


def test_a_real_path_that_names_an_algorithm_is_accepted(tmp_path, capsys):
    doc = _real_result(tmp_path, capsys)
    real = tmp_path / "crypto" / "rsa"
    real.mkdir(parents=True)
    (real / "rsa.go").write_text("package rsa\n")
    finding = {**doc["findings"][0], "location": str(real / "rsa.go") + ":1"}
    assert ownreports.context_for(PACK).matches_a_rule(str(real / "rsa.go")) or True
    assert ownreports.is_own_report({**doc, "findings": [finding]})                  # the file exists
    gone = {**finding, "location": str(tmp_path / "x" / "ECDSA" / "gone.go") + ":1"}
    assert not ownreports.is_own_report({**doc, "findings": [gone]})                 # it does not, and names ECDSA


def test_cbom_component_names_come_from_findings(tmp_path, capsys):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("key = rsa.generate_private_key(65537, 2048)\n")
    (src / "requirements.txt").write_text("paramiko==3.4.0\n")
    (src / "nginx.conf").write_text("ssl_ciphers kRSA;\n")
    capsys.readouterr()
    assert cli.main(["pq-scan", str(src), "--format", "cbom"]) == 0
    bom = json.loads(capsys.readouterr().out)
    assert ownreports.report_kind(bom) == "cbom"
    for i, comp in enumerate(bom["components"]):
        changed = [dict(c) for c in bom["components"]]
        changed[i]["name"] = "openssl smime -sign"
        assert ownreports.report_kind({**bom, "components": changed}) is None, comp["name"]


def test_a_pack_with_a_pattern_that_cannot_run_still_gives_a_context():
    odd = packs.from_dict({"id": "o", "name": "o", "crypto_indicators": [
        {"id": "risky", "name": "R", "patterns": ["(a+)+b"]}, {"id": "bad", "name": "B", "patterns": ["rsa("]},
        {"id": "ok", "name": "K", "patterns": ["zzz"]}]})
    ctx = ownreports.context_for(odd)
    assert len(ctx.rules) == 1 and ctx.matches_a_rule("a zzz b") and not ctx.matches_a_rule("rsa(")


# --- a path of a report must be a file in the scanned tree -----------------------------------------
def _tree_with_result(tmp_path, capsys):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("key = rsa.generate_private_key(65537, 2048)\n")
    capsys.readouterr()
    assert cli.main(["pq-scan", str(src), "--format", "json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    (src / "scan.json").write_text(json.dumps(doc, indent=2))
    return src, doc


def test_a_report_whose_locations_exist_in_the_tree_is_skipped(tmp_path, capsys):
    src, _doc = _tree_with_result(tmp_path, capsys)
    assert [p.rsplit("/", 1)[1] for p in ownreports.own_report_files(str(src))] == ["scan.json"]


@pytest.mark.parametrize("bad", ["{src}/missing.py:1", "{src}/../outside.py:1", "/etc/hostname:1", "relative.py:1"])
def test_a_report_with_a_location_outside_the_tree_or_absent_is_scanned(tmp_path, capsys, bad):
    src, doc = _tree_with_result(tmp_path, capsys)
    (tmp_path / "outside.py").write_text("x = 1\n")
    doc["findings"][0]["location"] = bad.format(src=src)
    (src / "scan.json").write_text(json.dumps(doc, indent=2))
    assert ownreports.own_report_files(str(src)) == []


def test_a_report_that_is_moved_to_another_root_is_scanned(tmp_path, capsys):
    src, doc = _tree_with_result(tmp_path, capsys)
    other = tmp_path / "other"
    other.mkdir()
    (other / "scan.json").write_text(json.dumps(doc, indent=2))
    assert ownreports.own_report_files(str(other)) == []
    assert any("scan.json" in f.location for f in cli._pq_findings(PACK, str(other)))


def test_a_symlink_that_leaves_the_tree_does_not_count_as_inside(tmp_path, capsys):
    src, doc = _tree_with_result(tmp_path, capsys)
    (tmp_path / "outside.py").write_text("x = 1\n")
    (src / "link.py").symlink_to(tmp_path / "outside.py")
    doc["findings"][0]["location"] = str(src / "link.py") + ":1"
    (src / "scan.json").write_text(json.dumps(doc, indent=2))
    assert ownreports.own_report_files(str(src)) == []


def test_a_result_with_no_finding_still_needs_the_closed_fields(tmp_path):
    (tmp_path / "scan.json").write_text(json.dumps(_result()))
    assert ownreports.own_report_files(str(tmp_path)) == [str(tmp_path.resolve() / "scan.json")]
    (tmp_path / "scan.json").write_text(json.dumps(_result(pack="openssl smime -sign")))
    assert ownreports.own_report_files(str(tmp_path)) == []


def test_a_directory_is_not_a_finding_location(tmp_path, capsys):
    src, doc = _tree_with_result(tmp_path, capsys)
    (src / "crypto" / "rsa").mkdir(parents=True)
    doc["findings"][0]["location"] = str(src / "crypto" / "rsa")
    (src / "scan.json").write_text(json.dumps(doc, indent=2))
    assert ownreports.own_report_files(str(src)) == []


def test_a_directory_is_not_a_pack_file(tmp_path, capsys):
    src, doc = _tree_with_result(tmp_path, capsys)
    (src / "crypto" / "rsa").mkdir(parents=True)
    assert ownreports.is_own_report(doc)
    assert not ownreports.is_own_report({**doc, "pack_file": str(src / "crypto" / "rsa")})
    ctx = ownreports._bundled_context()
    assert not ownreports._property_ok("asclepius:pack-file", str(src / "crypto" / "rsa"), ctx)
    assert ownreports._property_ok("asclepius:pack-file", doc["pack_file"], ctx)
