"""Tests for `asc dashboard` — build the offline web pack (and the loopback guard).

Serve mode opens a socket + browser, so these exercise --build (pure file output) and the
non-loopback refusal, which together cover the command's logic without binding a port.
"""

from __future__ import annotations

import json

from _web import web_source

from asclepius import cli, signing


def _repo_with_crypto(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "server.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
    )
    (repo / "pqc.py").write_text("from kyber_py.ml_kem import ML_KEM_1024\n")
    return repo


def test_web_assets_ship_with_package():
    """The dashboard is useless if its static files aren't packaged — guard that."""
    web = cli._web_assets_dir()
    for name in ("index.html", "app.js", "sample-data.js"):
        assert (web / name).is_file(), f"missing bundled dashboard asset: {name}"


def test_dashboard_build_writes_pack_with_real_scan(tmp_path):
    repo = _repo_with_crypto(tmp_path)
    out = tmp_path / "site"
    rc = cli.main(["dashboard", str(repo), "--build", str(out), "--no-open"])
    assert rc == 0
    for name in ("index.html", "app.js", "sample-data.js", "results.json"):
        assert (out / name).is_file(), f"build did not emit {name}"
    result = json.loads((out / "results.json").read_text())
    cats = {f["category"] for f in result["findings"]}
    assert "quantum-vulnerable" in cats          # the RSA key
    assert "quantum-safe" in cats                # the ML-KEM import
    # unsigned build must NOT fabricate an attestation
    assert not (out / "attestation.json").exists()


def test_dashboard_build_signed_attestation_verifies(tmp_path, real_signer):
    repo = _repo_with_crypto(tmp_path)
    sec_f, pub_f = tmp_path / "k.sec", tmp_path / "k.pub"
    signing.keygen(sec_f, pub_f)
    out = tmp_path / "site"
    rc = cli.main(["dashboard", str(repo), "--build", str(out), "--no-open",
                   "--secret", str(sec_f), "--public", str(pub_f), "--framework", "nist-800-53"])
    assert rc == 0
    blob = (out / "attestation.json").read_bytes()
    sig = (out / "attestation.json.sig").read_bytes()
    assert signing.verify(pub_f, blob, sig), "embedded attestation signature must verify"
    att = json.loads(blob)
    assert att["quantum_ready"] is False
    assert att["signer"]["algorithm"] == signing.ALGORITHM
    assert att.get("controls"), "framework controls should be mapped for nist-800-53"
    # the build also writes the CBOM the attestation seals, and `asc verify --cbom` accepts it
    assert att["schema_version"] == "3" and att["cbom"]["file"] == "attestation.cbom.json"
    assert cli.main(["verify", str(out / "attestation.json"), "--key", str(pub_f),
                     "--cbom", str(out / "attestation.cbom.json")]) == 0


def test_shipped_sample_is_the_current_format_with_relative_paths():
    """The demo dataset comes from scripts/gen-web-sample.py over tests/fixtures/quantum-estate:
    current schema, the same findings in all three files, and no absolute (private) path."""
    from pathlib import Path

    web = Path(cli.__file__).resolve().parent / "web"
    att = json.loads((web / "attestation.sample.json").read_text())
    res = json.loads((web / "results.sample.json").read_text())
    js = (web / "sample-data.js").read_text()
    assert att["schema_version"] == "3" and att["cbom"]["sha256"].startswith("sha256:")
    assert att["subject"]["path"] == "quantum-estate"
    assert len(att["findings"]) == len(res["findings"]) > 0
    assert {f["category"] for f in att["findings"]} >= {"quantum-vulnerable", "quantum-dependency"}
    for text in (js, json.dumps(att), json.dumps(res)):
        assert "/home/" not in text and "/Users/" not in text
    assert all(not f["location"].startswith("/") for f in att["findings"] + res["findings"])
    marker = "export const ASC_SAMPLE = "
    assert json.loads(js[js.index(marker) + len(marker):].rstrip().rstrip(";"))["attestation"] == att
    # the sample statement names its module, in one of the two forms that the tool writes
    module = att["signer"]["module"]
    assert signing.module_form(module)[0] in ("release", "development")
    development = "from a DEVELOPMENT build of the signer program" in js[:js.index(marker)]
    assert development == (module["release"] is False)       # the header says which form the sample is


def test_dashboard_no_scan_build_omits_results(tmp_path):
    out = tmp_path / "site"
    rc = cli.main(["dashboard", "--no-scan", "--build", str(out), "--no-open"])
    assert rc == 0
    assert (out / "index.html").is_file()
    assert (out / "sample-data.js").is_file()
    assert not (out / "results.json").exists()  # --no-scan serves the bundled sample only


def test_dashboard_refuses_nonloopback_without_insecure(capsys):
    # Must fail (exit 2) BEFORE building or binding — never expose the inventory by default.
    rc = cli.main(["dashboard", "--no-scan", "--host", "0.0.0.0"])  # noqa: S104 — asserting we REFUSE this
    assert rc == 2
    assert "loopback" in capsys.readouterr().err.lower()


# --- the Evidence panel must not claim a signature check it does not do ------------------
def _app_js():
    return web_source()


def test_panel_does_not_claim_verification():
    js = _app_js()
    assert "VERIFY OFFLINE" not in js
    assert "OFFLINE SIGNATURE VERIFICATION" not in js
    assert js.count('"Integrity check"') == 2 and "INTEGRITY CHECK" not in js   # two buttons, sentence case
    assert "openVerify" not in js and js.count("onClick: act.openIntegrity") == 2
    assert "asc verify" in js
    assert "It does not check the ML-DSA signature." in js


def test_panel_names_no_trust_anchor_it_never_loads():
    # the old panel showed a "LOAD TRUST ANCHOR" step: the browser loads no key at all
    js = _app_js()
    assert "TRUST ANCHOR" not in js and "root-ca" not in js


def test_tampered_dashboard_attestation_fails_asc_verify(tmp_path, real_signer):
    repo = _repo_with_crypto(tmp_path)
    sec_f, pub_f = tmp_path / "k.sec", tmp_path / "k.pub"
    signing.keygen(sec_f, pub_f)
    out = tmp_path / "site"
    assert cli.main(["dashboard", str(repo), "--build", str(out), "--no-open",
                     "--secret", str(sec_f), "--public", str(pub_f)]) == 0
    att = out / "attestation.json"
    assert cli.main(["verify", str(att), "--key", str(pub_f)]) == 0
    att.write_text(att.read_text().replace('"quantum_ready": false', '"quantum_ready": true'))
    assert cli.main(["verify", str(att), "--key", str(pub_f)]) == 1


# --- the page claims only what a loaded file states (issue #28) ----------------------------------------
UNSUPPORTED = ("AIR-GAPPED ENCLAVE", "NO EGRESS", "VENDOR CLOUD", "INVENTORY HELD ON-PREM", "SIGNED SUBJECT",
               "ALREADY MIGRATED", "ACVP", "SPARK", "QSL", "Exposure Queue", "Attestation Posture", "POSTURE SIGNED",
               "> attestation.json", "From the signed attestation")


def test_page_makes_no_claim_that_no_loaded_file_states():
    js = web_source()
    for text in UNSUPPORTED:
        assert text not in js, text
    assert "This page makes no network request." in js


def test_overview_states_the_evidence_status():
    from _web import WEB

    src = (WEB / "view-overview.js").read_text()
    assert "As stated by the loaded file. This page does not check the signature. Run" in src
    assert "asc verify" in src
    for source in ("From the attestation", "From results.json, not signed", "From migration.json, not signed"):
        assert source in web_source(), source
