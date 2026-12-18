"""Every field that the tool writes into results.json, attestation.json and migration.json shows on the
dashboard, or is in NOT_SHOWN with the reason.

How: real outputs of the tool over the test estate, with the optional fields that this tree does not
produce added. Each value becomes a marker: one marker for each path of a field, so a value of one
path is the same in every list item and in every file. scripts/render-web-text.mjs renders each view
and the detail panel of each primitive from those files, and each marker must be in that text. A
field that the page uses as words (a category, a role) or as a switch (a boolean) is in KEEP: its
value stays, and the page shows it in words. A new key of an output fails
test_every_schema_key_is_in_the_sample_or_not_shown until the page shows it."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from asclepius import cli, ownreports

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = Path(__file__).parent / "fixtures" / "quantum-estate"

NOT_SHOWN = {
    "tool": "names the format of the file, not a result",
    "type": "names the format of the file, not a result",
    "schema_version": "names the format of the file, not a result",
    "clean": "the exit rule of the daily scan; the page shows the determination and each blocker instead",
}
# fields that drive the page: their value stays, and the page shows it in words
KEEP = {
    "category", "relevance", "role", "quantum_ready", "framework", "fail_on", "algorithm", "kind",
    "digest_truncated", "unreadable_truncated", "scanned", "truncated", "gates", "filled", "language",
    "confidence", "severity", "target", "baseline_status", "certificate_parser", "plan_sections", "fix_type",
    "cnsa", "state",
}


def _add_certificate_and_settings(tree):
    """A certificate (its inventory record), a settings file and a key: the fix types `reissue` and
    `config` and the certificate fields, which the code-only estate does not produce."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ingress.example")])
    utc = datetime.timezone.utc
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(77).not_valid_before(datetime.datetime(2025, 1, 1, tzinfo=utc))
            .not_valid_after(datetime.datetime(2031, 1, 1, tzinfo=utc)).sign(key, hashes.SHA256()))
    (tree / "tls-ingress" / "ingress.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tree / "tls-ingress" / "nginx.conf").write_text("ssl_ecdh_curve X25519:prime256v1;\n")
    (tree / "telemetry" / "poetry.lock").write_text('[[package]]\nname = "paramiko"\nversion = "3.4.0"\n')


@pytest.fixture(scope="module")
def outputs(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("on-page")
    tree, out = tmp / "estate", tmp / "site"
    shutil.copytree(FIXTURE, tree)
    _add_certificate_and_settings(tree)
    sec, pub = tmp / "k.sec", tmp / "k.pub"
    assert cli.main(["keygen", "--secret-out", str(sec), "--public-out", str(pub)]) == 0
    st = tmp / "status.yml"          # a status file with one decision: the status fields on the page
    assert cli.main(["pq-scan", str(tree), "--write-status", str(st)]) == 0
    from asclepius import packs, status
    entries = packs.safe_load_yaml(st.read_text())
    entries["findings"][0].update(status="accepted", owner="pki-team", note="tracked in PKI-12")
    st.write_text(status.dump(entries))
    assert cli.main(["dashboard", str(tree), "--build", str(out), "--no-open", "--secret", str(sec),
                     "--public", str(pub), "--framework", "omb-m-26-15", "--profile", "cnsa-2.0",
                     "--status", str(st)]) == 0
    docs = {name: json.loads((out / f"{name}.json").read_text()) for name in ("results", "attestation", "migration")}
    # optional fields that this tree does not produce
    res = docs["results"]
    res["gating"] = {"fail_on": "high", "suppressed": 1,
                     "baseline": {"path": "b.json", "new": 1, "unchanged": 1, "fixed": 1}}
    res["pack_file"], res["pack_sha256"] = "pq-readiness.yaml", "sha256:" + "1" * 64
    for f in res["findings"]:
        f.setdefault("ecosystem", "pypi")
        f.setdefault("pack_id", "pq-readiness")
        f.setdefault("confidence", "low")
        f.setdefault("baseline_status", "new")
    return docs


def _marked(docs):
    """The documents with each value at a path replaced by the marker of that path."""
    markers: dict[str, str] = {}

    def mark(v, path):
        key = path.rsplit(".", 1)[-1]
        if isinstance(v, dict):
            return {k: mark(x, f"{path}.{k}" if path else k) for k, x in v.items()}
        if isinstance(v, list):
            return [mark(x, path) for x in v]
        if key in KEEP or key in NOT_SHOWN or isinstance(v, bool) or v is None:
            return v
        m = markers.setdefault(path, f"zq{len(markers) + 1}x")
        return int(m[2:-1]) + 7000 if isinstance(v, int) else m

    # one path for one field in each file: findings[].detail is one marker in results and attestation
    return {name: mark(doc, "") for name, doc in docs.items()}, markers


def _render(files, tmp_path):
    node = shutil.which("node")
    if node is None:
        if os.environ.get("ASCLEPIUS_REQUIRE_NODE") == "1":
            pytest.fail("node is required (ASCLEPIUS_REQUIRE_NODE=1) but not found")
        pytest.skip("node not installed")
    args = [node, str(ROOT / "scripts" / "render-web-text.mjs"), str(ROOT / "python" / "src" / "asclepius" / "web")]
    for name, doc in files.items():
        p = tmp_path / f"{name}.json"
        p.write_text(json.dumps(doc))
        args += [f"--{name}", str(p)]
    proc = subprocess.run(args, capture_output=True, text=True, timeout=120, check=False)  # noqa: S603 — fixed argv
    assert proc.returncode == 0, proc.stderr[-2000:]
    return proc.stdout


# true/false fields the page shows in words of a view, not as "path  value"
SHOWN_AS_WORDS = {"sections.filled": "the badge of each plan section",
                  "findings.certificate.self_signed": "self-signed or by the issuer, in the certificate block",
                  "findings.transitive": "the words transitive (lock file) in the tags of a location"}


def _bool_paths(v, path, out):
    if isinstance(v, dict):
        for k, x in v.items():
            _bool_paths(x, f"{path}.{k}" if path else k, out)
    elif isinstance(v, list):
        for x in v:
            _bool_paths(x, path, out)
    elif isinstance(v, bool) and path.rsplit(".", 1)[-1] not in NOT_SHOWN:
        out.add(path)
    return out


def test_every_output_field_is_on_the_page(outputs, tmp_path):
    marked, markers = _marked(outputs)
    text = _render(marked, tmp_path)
    missing = sorted(path for path, m in markers.items()
                     if m not in text and str(int(m[2:-1]) + 7000) not in text)
    assert not missing, f"not on any view: {missing}"
    # a true/false field cannot carry a marker: its path is the label of its row (the flat fields of
    # Evidence and the scope), so the line "<path>" must be in the text, a whole line, not a part of a word
    lines = set(text.splitlines())
    flags = set()
    for doc in outputs.values():
        _bool_paths(doc, "", flags)
    unseen = sorted(p for p in flags if p not in SHOWN_AS_WORDS and p not in lines and p.split(".", 1)[-1] not in lines)
    assert not unseen, f"true/false fields not on any view: {unseen}"


def _schema_keys(schema, out):
    if isinstance(schema, tuple) and schema and schema[0] == "map":
        for k, v in schema[1].items():
            out.add(k)
            _schema_keys(v, out)
    elif isinstance(schema, tuple) and schema and schema[0] in ("list", "or", "finding"):
        for part in schema[1:]:
            _schema_keys(part, out)
    return out


def _doc_keys(v, out):
    if isinstance(v, dict):
        for k, x in v.items():
            out.add(k)
            _doc_keys(x, out)
    elif isinstance(v, list):
        for x in v:
            _doc_keys(x, out)
    return out


def test_every_schema_key_is_in_the_sample_or_not_shown(outputs):
    """A key of an exact schema that the sample does not hold is a field that this test cannot see."""
    keys = set()
    for schema in (ownreports._RESULT, ownreports._ATTESTATION, ownreports._MIGRATION_CORE):
        _schema_keys(schema, keys)
    seen = set()
    for doc in outputs.values():
        _doc_keys(doc, seen)
    assert not sorted(keys - seen - set(NOT_SHOWN))


def test_not_shown_fields_have_a_reason():
    assert all(len(reason) > 20 for reason in NOT_SHOWN.values())
