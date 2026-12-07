"""A key FILE with the header `ENCRYPTED PRIVATE KEY` (PKCS#8 with a passphrase) is a finding.

The header names no algorithm and the body does not parse without the passphrase. The file-level
pass gave NO finding for it, while the same block inside a text file was reported. The use is certain
and only the type is unknown: it is reported as a private key, at high confidence."""
import builtins
import json
import shutil
import subprocess

import pytest

from asclepius import cli, engine, ownreports, packs

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
BLOCK = ("-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFHDBOBgkqhkiG9w0BBQ0wQTApBgkqhkiG9w0BBQwwHAQI\n"
         "-----END ENCRYPTED PRIVATE KEY-----\n")
DETAIL = "private key (PEM block found, not parsed — encrypted, split or malformed; type unknown, treat as classical)"


@pytest.mark.parametrize("name", ["server.key", "tls.pem", "id.der"])
def test_an_encrypted_pkcs8_key_file_is_a_high_confidence_finding(tmp_path, name):
    (tmp_path / name).write_text(BLOCK)
    found = engine.scan_certificates([str(tmp_path)])
    assert [(f.category, f.detail, f.confidence) for f in found] == [("quantum-vulnerable", DETAIL, "high")]
    assert DETAIL in ownreports._DETAIL_FIXED


def test_it_fails_a_gate_and_is_in_each_output(tmp_path, capsys):
    (tmp_path / "server.key").write_text(BLOCK)
    assert cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable", "--format", "json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert [f["detail"] for f in out["findings"]] == [DETAIL] and ownreports.is_own_report(out)
    assert cli._attestation_dict(PACK, str(tmp_path), None, None)["quantum_ready"] is False


def test_the_same_result_without_the_certificate_library(tmp_path, monkeypatch):
    real = builtins.__import__

    def no_crypto(name, *a, **k):
        if name == "cryptography" or name.startswith("cryptography."):
            raise ImportError(name)
        return real(name, *a, **k)

    (tmp_path / "server.key").write_text(BLOCK)
    monkeypatch.setattr(builtins, "__import__", no_crypto)
    found = engine.scan_certificates([str(tmp_path)])
    assert [(f.detail, f.confidence) for f in found] == [(DETAIL, "high")]


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs the openssl command")
def test_a_real_key_that_openssl_encrypts(tmp_path):
    key = tmp_path / "enc.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-aes256",
                    "-pass", "pass:x", "-out", str(key)], check=True, capture_output=True)
    assert key.read_text().startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert [f.detail for f in engine.scan_certificates([str(tmp_path)])] == [DETAIL]


def test_the_other_headers_keep_their_result(tmp_path):
    (tmp_path / "bad.pem").write_text("-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n")
    (tmp_path / "rsa.key").write_text("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nMIIE\n"
                                      "-----END RSA PRIVATE KEY-----\n")
    got = {f.location.rsplit("/", 1)[1]: (f.detail, f.confidence) for f in engine.scan_certificates([str(tmp_path)])}
    assert got == {"bad.pem": ("unread key/cert material (unparsed/malformed — inspect manually)", "low"),
                   "rsa.key": ("RSA key/cert material (unparsed/malformed — inspect manually)", "low")}


# --- the inventory says "not parsed" (review O2) ----------------------------------------------------
def test_a_cbom_component_states_the_detail_of_its_findings(tmp_path, capsys):
    """The name of a component is short: an unparsed block is "private key", a parsed key "RSA-2048".
    The component carries the full detail of its findings, so a reader of the CBOM alone can tell."""
    (tmp_path / "server.key").write_text(BLOCK)
    (tmp_path / "a.py").write_text("k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    (tmp_path / "b.py").write_text("from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n")
    assert cli.main(["pq-scan", str(tmp_path), "--format", "cbom"]) == 0
    cbom = json.loads(capsys.readouterr().out)
    by_name = {c["name"]: [p["value"] for p in c["properties"] if p["name"] == "asclepius:detail"]
               for c in cbom["components"]}
    assert by_name["private key"] == [DETAIL]
    assert by_name["RSA"] and all(d.startswith("RSA") for d in by_name["RSA"])
    assert by_name["RSA"] == sorted(set(by_name["RSA"])) and len(by_name["RSA"]) <= 5
    assert ownreports.report_kind(cbom) == "cbom"
    hostile = json.loads(json.dumps(cbom))
    for p in hostile["components"][0]["properties"]:
        if p["name"] == "asclepius:detail":
            p["value"] = "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)"
    assert ownreports.report_kind(hostile) is None
