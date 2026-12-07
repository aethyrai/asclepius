"""Exposure score: Mosca's inequality per finding. It SORTS; it never gates.

    exposure_years = scan_year + data_lifetime_years + migration_years - horizon(role)

Horizons come from docs/standards (OMB M-26-15 phases 3 and 4, NIST IR 8547 page 13): 2030 for key
establishment, 2031 for digital signatures. Lifetime and migration time are tool assumptions that
every output prints.
"""
import dataclasses
import json
from pathlib import Path

import pytest
import yaml
from _web import web_source

from asclepius import cli, packs, policy, report, risk, signing, tui
from asclepius.engine import Finding

CFG = risk.RiskConfig(data_lifetime_years=10, migration_years=5,
                      horizon_key_establishment=2030, horizon_signature=2031)
PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))


def _f(detail, category="quantum-vulnerable", location="a.py:1"):
    return Finding(target="codebase", category=category, detail=detail, location=location)


def test_defaults_come_from_the_recorded_standards():
    d = risk.RiskConfig()
    assert (d.data_lifetime_years, d.migration_years) == (10, 5)
    assert (d.horizon_key_establishment, d.horizon_signature) == (2030, 2031)
    readme = (Path(__file__).parents[2] / "docs" / "standards" / "README.md").read_text()
    assert "2030: horizon for key establishment" in readme and "2031: horizon for digital signatures" in readme


def test_key_establishment_score():
    e = risk.exposure_for(_f("ECDH key exchange"), CFG, 2026)
    assert (e.role, e.exposure_years) == ("key-establishment", 11)   # 2026+10+5-2030
    assert e.as_dict() == {"role": "key-establishment", "exposure_years": 11}


def test_signature_score():
    e = risk.exposure_for(_f("ECDSA signature"), CFG, 2026)
    assert (e.role, e.exposure_years) == ("signature", 10)           # 2026+10+5-2031


def test_rsa_takes_the_worse_role():
    assert risk.exposure_for(_f("RSA"), CFG, 2026).role == "key-establishment"


def test_an_unknown_algorithm_uses_the_key_establishment_horizon():
    e = risk.exposure_for(_f("Brand new asymmetric thing"), CFG, 2026)
    assert (e.role, e.exposure_years) == ("unknown", 11)


def test_weakened_and_safe_have_no_score():
    assert risk.exposure_for(_f("MD5", "quantum-weakened"), CFG, 2026).exposure_years is None
    assert risk.exposure_for(_f("ML-KEM", "quantum-safe"), CFG, 2026).exposure_years is None


def test_a_dependency_finding_has_a_score():
    e = risk.exposure_for(_f("ecdsa (pypi) provides ECDSA", "quantum-dependency"), CFG, 2026)
    assert e.exposure_years is not None


def test_a_negative_score_is_kept():
    cfg = risk.RiskConfig(data_lifetime_years=0, migration_years=1)
    assert risk.exposure_for(_f("ECDH"), cfg, 2026).exposure_years == -3      # 2026+0+1-2030


@pytest.mark.parametrize(("detail", "role"), [
    ("SSH: curve25519-sha256 in KexAlgorithms", "key-establishment"),
    ("SSH: gss-group14-sha256- in GSSAPIKexAlgorithms", "key-establishment"),
    ("SSH: ssh-rsa in HostKeyAlgorithms", "signature"),
    ("SSH: ssh-ed25519 in HostKey", "signature"),
    ("SSH: ssh-rsa in CASignatureAlgorithms", "signature"),
    ("SSH: ssh-rsa in PubkeyAcceptedAlgorithms", "signature"),
    ("TLS: ECDHE-RSA-AES256-GCM-SHA384 in ssl_ciphers", "key-establishment"),
    ("TLS: X25519 in ssl_ecdh_curve", "key-establishment"),
    ("TLS: finite-field DH parameters in ssl_dhparam", "key-establishment"),
    ("TLS: RSA in SSLOpenSSLConfCmd SignatureAlgorithms", "signature"),
    ("TLS: ecdsa_secp256r1_sha256 in ssl-default-bind-sigalgs", "signature"),
    ("TLS: aRSA in ssl_ciphers", "signature"),
    ("Ed25519 signature", "signature"), ("DSA", "signature"), ("JWT RS256", "signature"),
    ("X25519 key agreement", "key-establishment"), ("Diffie-Hellman", "key-establishment"),
    ("Elliptic-curve crypto (ECDSA/ECDH/EC — Shor-breakable)", "key-establishment"),   # both uses
])
def test_roles(detail, role):
    assert risk.exposure_for(_f(detail), CFG, 2026).role == role


def test_tie_puts_key_establishment_first():
    cfg = dataclasses.replace(CFG, horizon_signature=2030)
    a, b = _f("ECDSA signature", location="a.py:1"), _f("ECDH key exchange", location="z.py:1")
    assert sorted([a, b], key=lambda f: risk.sort_key(f, risk.exposure_for(f, cfg, 2026))) == [b, a]


def test_sort_order_is_score_then_role_then_location_and_none_last():
    fs = [_f("MD5", "quantum-weakened", "a.py:1"), _f("ECDSA signature", location="b.py:1"),
          _f("ECDH", location="c.py:2"), _f("ECDH", location="c.py:1"), _f("Brand new", location="a.py:9")]
    got = [f.location for f in risk.Scorer(CFG, 2026).sorted(fs)]
    assert got == ["c.py:1", "c.py:2", "a.py:9", "b.py:1", "a.py:1"]


def test_path_override_changes_lifetime():
    cfg = dataclasses.replace(CFG, overrides=({"path": "records/**", "data_lifetime_years": 30},))
    assert risk.exposure_for(_f("ECDH", location="records/x.py:3"), cfg, 2026).exposure_years == 31
    assert risk.exposure_for(_f("ECDH", location="/abs/repo/records/x.py:3"), cfg, 2026).exposure_years == 31
    assert risk.exposure_for(_f("ECDH", location="other/x.py:3"), cfg, 2026).exposure_years == 11


def test_the_first_matching_override_wins_and_a_category_override_matches():
    cfg = dataclasses.replace(CFG, overrides=(
        {"path": "records/**", "category": "quantum-dependency", "data_lifetime_years": 1},
        {"category": "quantum-dependency", "data_lifetime_years": 5},
        {"path": "records/**", "data_lifetime_years": 30}))
    assert risk.exposure_for(_f("ECDH", "quantum-dependency", "records/req.txt"), cfg, 2026).exposure_years == 2
    assert risk.exposure_for(_f("ECDH", "quantum-dependency", "x/req.txt"), cfg, 2026).exposure_years == 6
    assert risk.exposure_for(_f("ECDH", location="records/a.py:1"), cfg, 2026).exposure_years == 31


def test_inputs_dict_states_every_input_and_the_formula():
    d = risk.inputs_dict(CFG, 2026)
    assert d["scan_year"] == 2026 and d["data_lifetime_years"] == 10 and d["migration_years"] == 5
    assert d["horizon"] == {"key_establishment": 2030, "signature": 2031}
    assert "scan_year + data_lifetime_years + migration_years - horizon" in d["formula"]
    assert d["inputs_from"] == "tool defaults" and "OMB M-26-15" in d["horizon_source"]
    assert d["gates"] is False


# --- policy block ---------------------------------------------------------------------------------
def test_policy_risk_block_is_loaded(tmp_path):
    p = tmp_path / "p.yml"
    p.write_text(yaml.safe_dump({"risk": {
        "data_lifetime_years": 25, "migration_years": 3,
        "horizon": {"key_establishment": 2029, "signature": 2032},
        "overrides": [{"path": "services/patient-records/**", "data_lifetime_years": 30},
                      {"category": "quantum-dependency", "data_lifetime_years": 5}]}}))
    r = policy.load_policy(p).risk
    assert (r.data_lifetime_years, r.migration_years) == (25, 3)
    assert (r.horizon_key_establishment, r.horizon_signature) == (2029, 2032)
    assert len(r.overrides) == 2 and r.inputs_from == "policy file"
    assert risk.inputs_dict(r, 2026)["inputs_from"] == "policy file"


def test_a_policy_without_a_risk_block_uses_the_defaults(tmp_path):
    p = tmp_path / "p.yml"
    p.write_text("fail_on: high\n")
    assert policy.load_policy(p).risk == risk.RiskConfig()
    assert policy.Policy().risk == risk.RiskConfig()


@pytest.mark.parametrize("block", [
    {"data_lifetime_years": -1}, {"data_lifetime_years": "ten"}, {"migration_years": 101},
    {"data_lifetime_years": True}, {"migration_years": 1.5},
    {"horizon": {"key_establishment": 1999}}, {"horizon": {"signature": "soon"}},
    {"horizon": {"signature": 2201}}, {"horizon": "2030"}, {"horizon": {"kex": 2030}},
    {"overrides": [{"data_lifetime_years": 5}]},            # no path and no category
    {"overrides": [{"path": "x/**"}]},                      # no lifetime
    {"overrides": [{"path": "x/**", "data_lifetime_years": 500}]},
    {"overrides": [{"path": 5, "data_lifetime_years": 5}]},
    {"overrides": [{"category": "nope", "data_lifetime_years": 5}]},
    {"overrides": [{"path": "x", "data_lifetime_years": 5, "extra": 1}]},
    {"overrides": ["x"]}, {"overrides": "all"}, {"unknown_key": 1}, "ten years",
])
def test_bad_risk_block_is_a_policy_error(tmp_path, block):
    p = tmp_path / "p.yml"
    p.write_text(yaml.safe_dump({"risk": block}))
    with pytest.raises(policy.PolicyError):
        policy.load_policy(p)


# --- outputs --------------------------------------------------------------------------------------
@pytest.fixture
def tree(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "kex.py").write_text("from cryptography.hazmat.primitives.asymmetric import x25519\n"
                                "k = x25519.X25519PrivateKey.generate()\n")
    (src / "sign.py").write_text("sig = key.sign(data, ec.ECDSA(hashes.SHA256()))\n")
    (src / "old.py").write_text("import hashlib\nh = hashlib.md5(b'x')\n")
    return src


@pytest.mark.parametrize("cmd", ["pq-scan", "migrate", "attest"])
def test_bad_risk_block_makes_the_command_exit_2(tree, tmp_path, capsys, cmd):
    pol = tmp_path / "p.yml"
    pol.write_text("risk: {data_lifetime_years: -1}\n")
    extra = {"migrate": ["-o", str(tmp_path / "out")], "attest": ["--secret", "k.sec"]}.get(cmd, [])
    assert cli.main([cmd, str(tree), "--policy", str(pol), *extra]) == 2
    assert "policy error" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_score_does_not_change_exit_code_or_quantum_ready(tree, tmp_path, capsys):
    calm = tmp_path / "calm.yml"
    calm.write_text("fail_on: never\nrisk: {data_lifetime_years: 0, migration_years: 0}\n")
    alarm = tmp_path / "alarm.yml"
    alarm.write_text("fail_on: never\nrisk: {data_lifetime_years: 100, migration_years: 100}\n")
    for pol in (calm, alarm):
        assert cli.main(["pq-scan", str(tree), "--policy", str(pol), "--format", "json"]) == 0
    gate = tmp_path / "gate.yml"
    gate.write_text("fail_on: high\nrisk: {data_lifetime_years: 0, migration_years: 0}\n")
    assert cli.main(["pq-scan", str(tree), "--policy", str(gate)]) == 1     # negative score still gates
    capsys.readouterr()
    low = cli._attestation_dict(PACK, str(tree), None, None, risk_cfg=policy.load_policy(calm).risk)
    assert low["quantum_ready"] is False
    assert all(f["exposure"]["exposure_years"] < 0 for f in low["findings"]
               if f["category"] == "quantum-vulnerable")


def test_json_sarif_cbom_and_attestation_carry_the_score(tree, capsys, monkeypatch):
    monkeypatch.setattr(risk, "current_year", lambda: 2026)
    assert cli.main(["pq-scan", str(tree), "--format", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    by_file = {f["location"].rsplit("/", 1)[1].split(":")[0]: f["exposure"] for f in out["findings"]}
    assert by_file["kex.py"] == {"role": "key-establishment", "exposure_years": 11}
    assert by_file["sign.py"]["exposure_years"] in (10, 11)     # ECDSA: signature, or ECC both-uses
    assert by_file["old.py"] == {"role": "unknown", "exposure_years": None}
    assert out["risk_inputs"]["scan_year"] == 2026 and out["risk_inputs"]["gates"] is False

    assert cli.main(["pq-scan", str(tree), "--format", "sarif"]) == 0
    run = json.loads(capsys.readouterr().out)["runs"][0]
    props = [r["properties"] for r in run["results"]]
    assert {"exposure_years", "exposure_role"} <= set(props[0])
    assert any(p["exposure_years"] == 11 and p["exposure_role"] == "key-establishment" for p in props)
    assert json.loads(run["properties"]["asclepius:risk-inputs"])["scan_year"] == 2026

    assert cli.main(["pq-scan", str(tree), "--format", "cbom"]) == 0
    bom = json.loads(capsys.readouterr().out)
    comp = {p["name"]: p["value"] for c in bom["components"] for p in c["properties"]
            if "Curve25519" in c["name"] or "X25519" in c["name"]}
    assert comp["asclepius:exposure_years"] == "11" and comp["asclepius:exposure_role"] == "key-establishment"
    assert any(p["name"] == "asclepius:risk-inputs" for p in bom["metadata"]["properties"])

    att = cli._attestation_dict(PACK, str(tree), None, None)
    assert att["risk_inputs"]["scan_year"] == 2026
    assert all("exposure" in f for f in att["findings"])


def test_text_output_is_in_sort_order_and_states_the_inputs(tree, capsys, monkeypatch):
    monkeypatch.setattr(risk, "current_year", lambda: 2026)
    assert cli.main(["pq-scan", str(tree)]) == 0
    out = capsys.readouterr().out
    lines = [ln for ln in out.splitlines() if ln.startswith("  [")]
    assert "kex.py" in lines[0] and "exposure +11y" in lines[0] and "key-establishment" in lines[0]
    assert "old.py" in lines[-1] and "exposure" not in lines[-1]
    assert "exposure = scan year 2026 + data lifetime 10y + migration 5y - horizon" in out
    assert "tool defaults" in out and "does not gate" in out


def test_migration_plan_lists_the_most_exposed_family_first(tree, tmp_path, monkeypatch):
    monkeypatch.setattr(risk, "current_year", lambda: 2026)
    for i in range(5):                                       # many weakened hits must not outrank exposure
        (tree / f"old{i}.py").write_text("import hashlib\nh = hashlib.md5(b'x')\n")
    out = tmp_path / "plan"
    assert cli.main(["migrate", str(tree), "-o", str(out)]) == 0
    plan = (out / "MIGRATION_PLAN.md").read_text()
    order = [ln for ln in plan.splitlines() if ln.startswith("### ")]
    assert "exposure +11y" in order[0] and "Legacy hash" in order[-1]
    assert "## Exposure inputs" in plan and "scan year 2026" in plan


def test_migration_plan_uses_the_policy_inputs(tree, tmp_path, monkeypatch):
    monkeypatch.setattr(risk, "current_year", lambda: 2026)
    pol = tmp_path / "p.yml"
    pol.write_text("risk: {data_lifetime_years: 25, migration_years: 3}\n")
    out = tmp_path / "plan"
    assert cli.main(["migrate", str(tree), "-o", str(out), "--policy", str(pol)]) == 0
    plan = (out / "MIGRATION_PLAN.md").read_text()
    assert "data lifetime 25y" in plan and "policy file" in plan and "exposure +24y" in plan


def test_tui_exposure_view_sorts_by_the_score():
    scorer = risk.Scorer(CFG, 2026)
    fs = [_f("MD5 legacy hash", "quantum-weakened", "a.py:1")] * 3 + [
        _f("ECDSA signature", location="b.py:1"), _f("X25519 key agreement", location="c.py:1")]
    result = report.build_result(PACK, fs, ["codebase"], risk=scorer)
    model = tui.build_model(result["findings"], None)
    assert [a["exposure_years"] for a in model["exposure"]] == [11, 10, None]
    assert model["exposure"][0]["exposure_role"] == "key-establishment"


def test_dashboard_sorts_by_exposure_years():
    js = web_source()
    assert "f.exposure.exposure_years" in js and "exposureYears" in js
    assert "Exposure" in js and "risk_inputs" in js


def test_attest_and_dashboard_accept_a_policy(tree, tmp_path, monkeypatch):
    pytest.importorskip("dilithium_py")
    monkeypatch.setattr(risk, "current_year", lambda: 2026)
    pk, sk = signing.keygen()
    (tmp_path / "k.sec").write_bytes(sk)
    pol = tmp_path / "p.yml"
    pol.write_text("risk: {data_lifetime_years: 25}\n")
    att = tmp_path / "att.json"
    assert cli.main(["attest", str(tree), "--secret", str(tmp_path / "k.sec"), "-o", str(att),
                     "--policy", str(pol)]) == 0
    assert json.loads(att.read_text())["risk_inputs"]["data_lifetime_years"] == 25
    site = tmp_path / "site"
    assert cli.main(["dashboard", str(tree), "--build", str(site), "--no-open", "--policy", str(pol)]) == 0
    assert json.loads((site / "results.json").read_text())["risk_inputs"]["data_lifetime_years"] == 25


def test_an_auto_discovered_policy_supplies_the_risk_inputs(tree, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".asclepius.yml").write_text("fail_on: never\nrisk: {migration_years: 9}\n")
    assert cli.main(["pq-scan", str(tree), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["risk_inputs"]["migration_years"] == 9


def test_asymmetric_is_not_classified_as_a_weak_symmetric_cipher():
    from asclepius import mitigation

    assert mitigation.mitigation_for("Brand new asymmetric thing") is None
    assert mitigation.mitigation_for("Weak/legacy symmetric ciphers (DES/3DES/RC4)").family == "Weak symmetric"
