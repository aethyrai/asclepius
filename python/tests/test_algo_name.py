"""The CBOM name of a finding: the short algorithm name, from the detail of the finding.

The dashboard has the same rule in web/model.js (`algoName`). The whole table SHARED is also in
python/tests/web/model.test.mjs: one table for the two implementations (issue #28, review F6-5).
test_the_two_tables_hold_the_same_pairs reads that file and fails when the two tables differ."""
import json

import pytest

from asclepius import cli, ownreports, packs, report

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))

SHARED = [
    ("Elliptic-curve crypto (ECDSA/ECDH/EC — Shor-breakable) — use ML-KEM / ML-DSA", "Elliptic-curve crypto"),
    ("RSA (Shor-breakable) — use ML-KEM", "RSA"),
    ("Weak cipher (DES (legacy) — x) — y", "Weak cipher"),
    ("TLS: kRSA in ssl_ciphers", "kRSA (TLS setting)"),
    ("X.509 certificate RSA-2048 — Shor-breakable", "RSA-2048"),
    ("JWT classical signing algorithm (RS/ES/PS/EdDSA — Shor-breakable)", "JWT classical signing algorithm"),
    ("JSON Web Key with classical key type (RSA/EC/OKP — Shor-breakable)", "JSON Web Key with classical key type"),
    ("private key EC-P256 — Shor-breakable", "EC-P256"),
    ("SSH: ssh-rsa in HostKeyAlgorithms", "ssh-rsa (SSH setting)"),
    ("RSA", "RSA"),
    ("", ""),
    ("A (b) c (d) — e", "A c"),
    ("Open bracket (never closed — x", "Open bracket"),          # no close: the rest is the bracket
    ("Close only) — x", "Close only)"),                          # a stray close is text
    ("MD5 (legacy hash)", "MD5"),
    ("private key (PEM block found, not parsed — x", "private key"),
]


@pytest.mark.parametrize("detail, name", SHARED)
def test_the_name_of_a_detail(detail, name):
    assert report._algo_name(detail) == name


def test_no_name_of_the_bundled_pack_has_an_open_bracket():
    ctx = ownreports.context_for(PACK)
    assert len(ctx.known_details) > 20
    for name in ctx.algo_names():
        assert name.count("(") == name.count(")"), name
        assert " — " not in name, name


def test_the_cbom_of_an_elliptic_curve_finding_has_the_short_name(tmp_path, capsys):
    (tmp_path / "k.py").write_text("key = ec.generate_private_key(ec.SECP256R1())\n")
    assert cli.main(["pq-scan", str(tmp_path), "--format", "cbom"]) == 0
    cbom = json.loads(capsys.readouterr().out)
    names = [c["name"] for c in cbom["components"]]
    assert "Elliptic-curve crypto" in names and not [n for n in names if n.count("(") != n.count(")")]
    assert ownreports.report_kind(cbom) == "cbom"


def test_the_two_tables_hold_the_same_pairs():
    """The JavaScript test lists its pairs as ["detail", "name"] lines inside one test: read them."""
    import re
    from pathlib import Path

    js = (Path(__file__).parent / "web" / "model.test.mjs").read_text(encoding="utf-8")
    block = js.split("algoName matches report._algo_name on every pair of the shared table", 1)[1].split("];", 1)[0]
    string = r'"(?:[^"\\]|\\.)*"'
    pairs = {(json.loads(a), json.loads(b)) for a, b in re.findall(rf"\[({string}), ({string})\]", block)}
    assert pairs == set(SHARED)
