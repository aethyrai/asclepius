"""A rejected rule pattern, a key embedded in any text file, a hybrid IKE proposal."""
import base64

import fake_signer
import pytest
from _web import web_source

from asclepius import cli, engine, packs

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
RSA_LINE = "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"


def _pem(kind="PKCS8"):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(serialization.Encoding.PEM, getattr(serialization.PrivateFormat, kind),
                             serialization.NoEncryption()).decode()


# --- W1: a rejected pattern is never dropped silently ---------------------------------------------
@pytest.mark.parametrize(("pattern", "why"), [
    (r"(?:rsa\w*)+\.generate_private_key", "ReDoS guard"), (r"rsa\.generate_(private_key", "does not compile"),
])
def test_a_pack_with_a_rejected_pattern_is_invalid_and_cannot_scan(tmp_path, capsys, pattern, why):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text(RSA_LINE)
    bad = tmp_path / "bad.yaml"
    bad.write_text("id: bad\nname: bad\ncrypto_indicators:\n"
                   f"  - id: r1\n    name: R1\n    patterns: ['{pattern}']\n")
    assert cli.main(["validate", str(bad)]) == 1
    out = capsys.readouterr().out
    assert "INVALID" in out and "r1" in out and why in out
    assert cli.main(["pq-scan", str(src), "--pack", str(bad), "--fail-on-vulnerable"]) == 2
    err = capsys.readouterr().err
    assert "r1" in err and why in err


def test_every_pattern_of_the_bundled_pack_compiles_and_passes_the_guard():
    assert cli._pattern_errors(PACK) == []
    assert cli.main(["validate", "pq-readiness"]) == 0


# --- W2: a PEM block or a base64 PEM in ANY text file ---------------------------------------------
def _files(pem):
    one_line = pem.replace("\n", "\\n")
    b64 = base64.b64encode(pem.encode()).decode()
    return {
        ".env": f'PRIVATE_KEY="{one_line}"\n',
        "settings.py": f'KEY = """{pem}"""\n',
        "key.js": f"const key = `{pem}`;\n",
        "main.tf": f"resource \"x\" \"y\" {{\n  key = <<EOT\n{pem}EOT\n}}\n",
        "conf.toml": f'key = """\n{pem}"""\n',
        "conf.xml": f"<key>\n{pem}</key>\n",
        "app.properties": f"private.key={one_line}\n",
        "kubeconfig": f"users:\n- name: u\n  user:\n    client-key-data: {b64}\n",
        "notes.md": pem,
    }


@pytest.mark.parametrize("name", list(_files("x")))
def test_a_private_key_in_any_text_file_is_found_once_and_gates(tmp_path, name):
    (tmp_path / name).write_text(_files(_pem())[name])
    found = cli._pq_findings(PACK, str(tmp_path))
    assert len(found) == 1, [f.detail for f in found]
    assert "private key RSA-2048" in found[0].detail and "embedded" in found[0].detail
    assert found[0].confidence == "high" and found[0].category == "quantum-vulnerable"


def test_an_openssh_private_key_in_a_ci_file_is_found(tmp_path):
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    key = ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()).decode()
    body = "\n".join("      " + ln for ln in key.splitlines())
    (tmp_path / "ci.yml").write_text(f"deploy:\n  key: |\n{body}\n")
    found = cli._pq_findings(PACK, str(tmp_path))
    assert len(found) == 1 and "Ed25519" in found[0].detail and found[0].confidence == "high"


def test_a_certificate_in_a_json_string_is_found(tmp_path):
    pytest.importorskip("cryptography")
    import datetime
    import json

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=9))
            .sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    (tmp_path / "trust.json").write_text(json.dumps({"ca": pem}))
    found = cli._pq_findings(PACK, str(tmp_path))
    assert len(found) == 1 and "X.509 certificate RSA-2048" in found[0].detail


def test_a_key_file_is_not_reported_twice(tmp_path):
    (tmp_path / "server.key").write_text(_pem())
    found = cli._pq_findings(PACK, str(tmp_path))
    assert len(found) == 1 and "embedded" not in found[0].detail


def test_a_base64_value_that_is_not_a_pem_block_gives_nothing(tmp_path):
    (tmp_path / "x.env").write_text("TOKEN=" + base64.b64encode(b"-----BEGIN nothing useful").decode() + "\n"
                                    "OTHER=LS0tLS1CRUdJTi!!!\n")
    assert engine.scan_embedded_keys([str(tmp_path)]) == []


# --- W3: a hybrid IKE proposal is safe -------------------------------------------------------------
@pytest.mark.parametrize("line", [
    "proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768",
    "esp_proposals = aes256gcm16-ecp384-ke1_mlkem1024",
    "ike=aes256-sha384-modp3072-ke1_kyber768!",
])
def test_a_hybrid_ike_proposal_is_not_vulnerable(tmp_path, line):
    (tmp_path / "swanctl.conf").write_text(line + "\n")
    cats = {f.category for f in cli._pq_findings(PACK, str(tmp_path))}
    assert cats == {"quantum-safe"}


def test_a_classical_proposal_beside_a_hybrid_one_is_still_reported(tmp_path):
    (tmp_path / "swanctl.conf").write_text(
        "proposals = aes256gcm16-x25519-ke1_mlkem768\nesp_proposals = aes256gcm16-ecp384\n")
    found = cli._pq_findings(PACK, str(tmp_path))
    assert [f.location.rsplit(":", 1)[1] for f in found if f.category == "quantum-vulnerable"] == ["2"]


# --- W4 / W5: recall of the new rules --------------------------------------------------------------
@pytest.mark.parametrize(("name", "line", "rule"), [
    ("ipsec.conf", "ike=aes256-sha2;dh19", "vpn-ipsec"),
    ("ipsec.conf", "esp=aes256-sha2;dh14", "vpn-ipsec"),
    ("wg0.conf.j2", "PrivateKey = {{ wg_private_key }}", "vpn-ipsec"),
    ("wg0.conf.template", "PrivateKey = ${WG_KEY}", "vpn-ipsec"),
    ("deploy.sh", "gcloud kms keys create k --default-algorithm rsa-sign-pkcs1-2048-sha256", "cloud-kms"),
    ("deploy.sh", "gcloud kms keys create k --default-algorithm=ec-sign-p256-sha256", "cloud-kms"),
    ("pair.py", 'kms.generate_data_key_pair(KeyPairSpec="RSA_2048")', "cloud-kms"),
    ("key.py", 'kms.create_key(KeySpec="ECC_NIST_EDWARDS25519")', "cloud-kms"),
    ("vault.bicep", "    kty: 'RSA'", "azure-key-vault-bicep"),
    ("vault.bicep", "    kty: 'EC-HSM'", "azure-key-vault-bicep"),
    ("mail.sh", "openssl cms -encrypt -recip cert.pem -in m.txt", "smime"),
    ("mail.py", "env = pkcs7.PKCS7EnvelopeBuilder().set_data(data)", "smime"),
    ("release.sh", "gpg --armor --detach-sign artifact.tar.gz", "pgp"),
    ("release.sh", "gpg --encrypt -r ops@example.org backup.tar", "pgp"),
    ("setup.sh", "git config commit.gpgsign true", "pgp"),
    (".gitconfig", "  gpgsign = true", "pgp"),
])
def test_more_forms_of_the_new_rules(tmp_path, name, line, rule):
    (tmp_path / name).write_text(line + "\n")
    name_of = {r.id: r.name for r in PACK.crypto_rules}[rule]
    found = cli._pq_findings(PACK, str(tmp_path))
    assert any(name_of in f.detail and f.category == "quantum-vulnerable" for f in found), [f.detail for f in found]


@pytest.mark.parametrize(("name", "line"), [
    ("ipsec.conf", "ike=aes256-sha2;dh-none"), ("mail.sh", "openssl cms -verify -in m.p7s"),
    ("release.sh", "gpg --verify artifact.sig"), ("release.sh", "gpg --version"),
    ("notes.md", "We sign each release with gpg and check it."),
])
def test_forms_that_must_not_match(tmp_path, name, line):
    (tmp_path / name).write_text(line + "\n")
    assert not [f for f in cli._pq_findings(PACK, str(tmp_path))
                if f.category == "quantum-vulnerable" and f.confidence == "high"]


def test_a_base64_run_with_bad_padding_and_a_pack_file_are_skipped(tmp_path):
    (tmp_path / "x.env").write_text("K=LS0tLS1CRUdJTi" + "A" * 43 + "\n")           # not valid base64 length
    (tmp_path / "rules.yaml").write_text(
        "id: p\nname: p\ncrypto_indicators:\n  - {id: k, name: K, patterns: ['-----BEGIN PRIVATE KEY-----']}\n"
        "# -----BEGIN PRIVATE KEY-----\n# MIIE\n# -----END PRIVATE KEY-----\n")
    assert engine.scan_embedded_keys([str(tmp_path)]) == []


# --- the signed document says what a control row means -------------------------------
def test_the_attestation_says_that_a_control_row_is_evidence_not_an_assessment(tmp_path):
    (tmp_path / "a.py").write_text("shared = ML_KEM_768.encaps(pk)\n")
    att = cli._attestation_dict(PACK, str(tmp_path), "cnsa-2.0", None, module=fake_signer.MODULE)
    assert att["quantum_ready"] is True
    note = att["controls_note"]
    assert "EVIDENCE" in note and "not an assessment" in note
    assert "quantum_ready does not test" in note and "ML-KEM-768" in note
    plain = cli._attestation_dict(PACK, str(tmp_path), "nist-800-53", None, module=fake_signer.MODULE)["controls_note"]
    assert "EVIDENCE" in plain and "CNSA" not in plain
    assert "controls_note" not in cli._attestation_dict(PACK, str(tmp_path), None, None, module=fake_signer.MODULE)
    from pathlib import Path

    from asclepius import ownreports, tui

    assert ownreports.report_kind(att) == "attestation"
    assert "controls_note" in Path(tui.__file__).read_text()
    assert "controls_note" in web_source()


# --- wrapped and split keys ------------------------------------------------------------------------------------
def test_a_base64_key_that_is_wrapped_over_lines_is_found(tmp_path):
    b64 = base64.b64encode(_pem().encode()).decode()
    wrapped = "\n".join("    " + b64[i:i + 64] for i in range(0, len(b64), 64))
    (tmp_path / "secret.yaml").write_text(f"data:\n  tls.key: |\n{wrapped}\n")
    found = cli._pq_findings(PACK, str(tmp_path))
    assert len(found) == 1 and "private key RSA-2048" in found[0].detail
    assert found[0].location.endswith("secret.yaml:3")


@pytest.mark.parametrize(("name", "render"), [
    ("k.py", lambda lines: "KEY = (\n" + "".join(f'    "{ln}\\n"\n' for ln in lines) + ")\n"),
    ("k.js", lambda lines: "const k =\n" + " +\n".join(f"  '{ln}\\n'" for ln in lines) + ";\n"),
])
def test_a_key_split_into_string_literals_fails_a_gate(tmp_path, name, render):
    (tmp_path / name).write_text(render(_pem().strip().splitlines()))
    found = cli._pq_findings(PACK, str(tmp_path))
    assert len(found) == 1 and found[0].confidence == "high" and "private key" in found[0].detail
    assert cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable"]) == 1


def test_an_unparsed_certificate_block_stays_low_confidence(tmp_path):
    (tmp_path / "x.json").write_text('{"c": "-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----"}')
    found = engine.scan_embedded_keys([str(tmp_path)])
    assert len(found) == 1 and found[0].confidence == "low"
