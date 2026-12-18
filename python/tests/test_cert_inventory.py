"""Each parsed certificate carries an inventory record: subject, issuer, serial, validity, key,
signature algorithm, self-signed flag and SHA-256 fingerprint.

A migration team plans certificate re-issue by certificate, not by algorithm. The record goes into
the JSON result (`certificate` on the finding), the CBOM (one `certificate` asset for each
certificate, linked to its key asset) and the dashboard. A record holds text from the scanned tree,
so the own-report check accepts it only when the file at the finding's location gives the same
record again.
"""
import datetime
import json

import pytest

from asclepius import cli, engine, ownreports, packs, report

pytest.importorskip("cryptography")

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
UTC = datetime.timezone.utc


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(cn="svc.example", issuer=None, key=None, signer=None, serial=4660,
          not_after=datetime.datetime(2032, 6, 1, tzinfo=UTC)) -> x509.Certificate:
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(issuer or _name(cn))
            .public_key(key.public_key()).serial_number(serial)
            .not_valid_before(datetime.datetime(2025, 1, 2, 3, 4, 5, tzinfo=UTC)).not_valid_after(not_after)
            .sign(signer or key, hashes.SHA256()))


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _fingerprint(cert: x509.Certificate) -> str:
    return "sha256:" + cert.fingerprint(hashes.SHA256()).hex()


def test_a_certificate_file_gives_a_full_record(tmp_path):
    cert = _cert()
    (tmp_path / "svc.crt").write_bytes(_pem(cert))
    [f] = engine.scan_certificates([str(tmp_path)])
    assert f.certificate == {
        "subject": "CN=svc.example,O=Example", "issuer": "CN=svc.example,O=Example", "serial": "1234",
        "not_before": "2025-01-02T03:04:05Z", "not_after": "2032-06-01T00:00:00Z", "key": "RSA-2048",
        "signature_algorithm": "sha256WithRSAEncryption", "self_signed": True, "sha256": _fingerprint(cert),
    }


def test_a_ca_signed_certificate_names_its_issuer_and_is_not_self_signed(tmp_path):
    ca_key = ec.generate_private_key(ec.SECP384R1())
    leaf = _cert(cn="leaf.example", issuer=_name("Example CA"), key=ec.generate_private_key(ec.SECP256R1()),
                 signer=ca_key)
    (tmp_path / "leaf.pem").write_bytes(_pem(leaf))
    [f] = engine.scan_certificates([str(tmp_path)])
    rec = f.certificate
    assert rec["issuer"] == "CN=Example CA,O=Example" and rec["self_signed"] is False
    assert rec["key"] == "EC-secp256r1" and rec["signature_algorithm"] == "ecdsa-with-SHA256"


def test_a_key_file_has_no_certificate_record(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (tmp_path / "k.key").write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                       serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    [f] = engine.scan_certificates([str(tmp_path)])
    assert f.certificate is None


def test_pkcs7_pkcs12_and_embedded_certificates_have_records(tmp_path):
    a, b = _cert(cn="a.example", serial=1), _cert(cn="b.example", serial=2)
    (tmp_path / "chain.p7b").write_bytes(pkcs7.serialize_certificates([a, b], serialization.Encoding.PEM))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    c = _cert(cn="c.example", key=key, serial=3)
    (tmp_path / "c.p12").write_bytes(pkcs12.serialize_key_and_certificates(
        b"c", key, c, None, serialization.NoEncryption()))
    d = _cert(cn="d.example", serial=4)
    (tmp_path / "secret.yaml").write_text("tls.crt: |\n  " + _pem(d).decode().replace("\n", "\n  ") + "\n")
    found = engine.scan_certificates([str(tmp_path)]) + engine.scan_embedded_keys([str(tmp_path)])
    assert sorted(f.certificate["subject"] for f in found) == [
        "CN=a.example,O=Example", "CN=b.example,O=Example", "CN=c.example,O=Example", "CN=d.example,O=Example"]


def test_a_hostile_subject_is_cleaned_in_the_result(tmp_path):
    cert = _cert(cn="evil‮cod.exe")
    (tmp_path / "x.crt").write_bytes(_pem(cert))
    findings = engine.scan_certificates([str(tmp_path)])
    out = report.build_result(PACK, findings, ["certs"])
    assert out["findings"][0]["certificate"]["subject"] == "CN=evil?cod.exe,O=Example"


def _result_file(tmp_path, cert: x509.Certificate) -> dict:
    (tmp_path / "svc.crt").write_bytes(_pem(cert))
    return report.build_result(PACK, engine.scan_certificates([str(tmp_path)]), ["certs"])


def _ctx(tmp_path):
    return ownreports.Context(ownreports._bundled_context().known_details, ownreports._bundled_context().rules,
                              root=str(tmp_path.resolve()))


def test_a_result_with_a_certificate_record_is_own_output(tmp_path):
    out = _result_file(tmp_path, _cert())
    assert "certificate" in out["findings"][0]
    assert ownreports.report_kind(json.loads(json.dumps(out)), _ctx(tmp_path)) == "result"


@pytest.mark.parametrize("field", ["subject", "issuer", "serial", "not_after", "self_signed", "sha256"])
def test_a_forged_certificate_record_is_not_own_output(tmp_path, field):
    out = _result_file(tmp_path, _cert())
    rec = out["findings"][0]["certificate"]
    rec[field] = (not rec[field]) if isinstance(rec[field], bool) else rec[field][:-1] + "0"
    assert ownreports.report_kind(out, _ctx(tmp_path)) is None


def test_a_record_that_names_a_missing_or_keyless_file_is_not_own_output(tmp_path):
    out = _result_file(tmp_path, _cert())
    (tmp_path / "svc.crt").write_text("not a certificate any more\n")
    assert ownreports.report_kind(out, _ctx(tmp_path)) is None
    out["findings"][0]["certificate"]["extra"] = "x"
    assert ownreports.report_kind(out, _ctx(tmp_path)) is None


def _cbom(tmp_path, *certs) -> dict:
    for i, cert in enumerate(certs):
        (tmp_path / f"c{i}.crt").write_bytes(_pem(cert))
    return json.loads(report.format_cbom(engine.scan_certificates([str(tmp_path)])))


def test_the_cbom_has_one_certificate_asset_for_each_certificate(tmp_path):
    a, b = _cert(cn="a.example", serial=1), _cert(cn="b.example", serial=2)
    bom = _cbom(tmp_path, a, b)
    certs = [c for c in bom["components"] if c["cryptoProperties"]["assetType"] == "certificate"]
    keys = {c["bom-ref"]: c for c in bom["components"]
            if c["cryptoProperties"]["assetType"] == "related-crypto-material"}
    assert sorted(c["name"] for c in certs) == ["CN=a.example,O=Example", "CN=b.example,O=Example"]
    one = next(c for c in certs if c["name"].startswith("CN=a."))
    props = one["cryptoProperties"]["certificateProperties"]
    assert props == {
        "subjectName": "CN=a.example,O=Example", "issuerName": "CN=a.example,O=Example",
        "notValidBefore": "2025-01-02T03:04:05Z", "notValidAfter": "2032-06-01T00:00:00Z",
        "subjectPublicKeyRef": props["subjectPublicKeyRef"], "certificateFormat": "X.509",
        "certificateExtension": "crt"}
    assert keys[props["subjectPublicKeyRef"]]["name"] == "RSA-2048"
    assert one["evidence"]["occurrences"] == [{"location": str(tmp_path / "c0.crt")}]
    names = {p["name"]: p["value"] for p in one["properties"]}
    assert names == {"asclepius:quantum-status": "vulnerable", "asclepius:certificate-sha256": _fingerprint(a),
                     "asclepius:serial": "1", "asclepius:signature-algorithm": "sha256WithRSAEncryption",
                     "asclepius:self-signed": "true", "asclepius:key": "RSA-2048"}


def test_one_certificate_in_two_files_is_one_asset_with_two_occurrences(tmp_path):
    a = _cert()
    bom = _cbom(tmp_path, a, a)
    [one] = [c for c in bom["components"] if c["cryptoProperties"]["assetType"] == "certificate"]
    assert len(one["evidence"]["occurrences"]) == 2


def test_a_cbom_with_certificate_assets_is_own_output_and_a_forged_one_is_not(tmp_path):
    bom = _cbom(tmp_path, _cert())
    assert ownreports.report_kind(bom, _ctx(tmp_path)) == "cbom"
    cert = next(c for c in bom["components"] if c["cryptoProperties"]["assetType"] == "certificate")
    cert["cryptoProperties"]["certificateProperties"]["subjectName"] = "CN=rsa.example"
    assert ownreports.report_kind(bom, _ctx(tmp_path)) is None


def test_the_pq_scan_json_output_holds_the_record(tmp_path, capsys):
    (tmp_path / "svc.crt").write_bytes(_pem(_cert()))
    cli.main(["pq-scan", str(tmp_path), "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    [f] = [f for f in out["findings"] if "certificate" in f]
    assert f["certificate"]["key"] == "RSA-2048"


def test_a_post_quantum_certificate_record_names_its_parameter_set(tmp_path):
    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    key = mldsa.MLDSA65PrivateKey.generate()
    nm = _name("pq.example")
    now = datetime.datetime(2026, 1, 1, tzinfo=UTC)
    cert = (x509.CertificateBuilder().subject_name(nm).issuer_name(nm).public_key(key.public_key())
            .serial_number(7).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
            .sign(key, None))
    (tmp_path / "pq.crt").write_bytes(_pem(cert))
    [f] = engine.scan_certificates([str(tmp_path)])
    assert f.category == "quantum-safe" and f.certificate["key"] == "ML-DSA-65"
    assert f.certificate["signature_algorithm"] in ("ML-DSA-65", "2.16.840.1.101.3.4.3.18")


def test_certificate_fields_on_another_asset_or_a_bare_certificate_asset_are_not_own_output(tmp_path):
    bom = _cbom(tmp_path, _cert())
    cert = next(c for c in bom["components"] if c["cryptoProperties"]["assetType"] == "certificate")
    key = next(c for c in bom["components"] if c["cryptoProperties"]["assetType"] == "related-crypto-material")
    ctx = _ctx(tmp_path)

    def kind_with(change):
        forged = json.loads(json.dumps(bom))
        change(forged)
        return ownreports.report_kind(forged, ctx)

    def by_ref(forged, ref):
        return next(c for c in forged["components"] if c["bom-ref"] == ref)

    # free text in the certificate fields of a key asset
    assert kind_with(lambda b: by_ref(b, key["bom-ref"])["cryptoProperties"].update(
        certificateProperties={"subjectName": "anything"})) is None
    assert kind_with(lambda b: by_ref(b, key["bom-ref"])["properties"].append(
        {"name": "asclepius:key", "value": "RSA-2048"})) is None
    # a certificate asset with algorithm properties, or with no occurrence
    assert kind_with(lambda b: by_ref(b, cert["bom-ref"])["cryptoProperties"].update(
        algorithmProperties={"nistQuantumSecurityLevel": 0})) is None
    assert kind_with(lambda b: by_ref(b, cert["bom-ref"]).update(evidence={"occurrences": []})) is None
    # a second occurrence that holds another certificate
    (tmp_path / "other.crt").write_bytes(_pem(_cert(cn="other.example", serial=9)))
    assert kind_with(lambda b: by_ref(b, cert["bom-ref"])["evidence"]["occurrences"].append(
        {"location": str(tmp_path / "other.crt")})) is None


def test_an_embedded_certificate_record_is_checked_against_its_text_file(tmp_path):
    cert = _cert(cn="d.example")
    secret = tmp_path / "secret.yaml"
    secret.write_text("tls.crt: |\n  " + _pem(cert).decode().replace("\n", "\n  ") + "\n")
    out = report.build_result(PACK, engine.scan_embedded_keys([str(tmp_path)]), ["certs"])
    assert out["findings"][0]["location"].endswith("secret.yaml:2")
    assert ownreports.report_kind(out, _ctx(tmp_path)) == "result"
    secret.write_text("no certificate here\n")
    assert ownreports.report_kind(out, _ctx(tmp_path)) is None


def test_records_at_a_path_that_is_not_a_readable_certificate_file(tmp_path):
    assert engine.certificate_records_at(str(tmp_path / "missing.crt")) == []
    assert engine.certificate_records_at(str(tmp_path / "missing.yaml")) == []
    real = tmp_path / "real.crt"
    real.write_bytes(_pem(_cert()))
    (tmp_path / "link.crt").symlink_to(real)
    assert engine.certificate_records_at(str(tmp_path / "link.crt")) == []
    assert len(engine.certificate_records_at(str(real))) == 1


def test_a_key_of_a_type_the_tool_does_not_know_is_named_by_its_class():
    class OddPublicKey:
        pass
    assert engine._key_label(OddPublicKey()) == "OddPublicKey"
