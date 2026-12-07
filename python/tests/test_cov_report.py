"""Coverage for SARIF confidence tagging and CBOM algorithm-name normalisation (report.py)."""

from __future__ import annotations

import json

import pytest

from asclepius import report
from asclepius.engine import Finding
from asclepius.packs import Pack


def test_sarif_marks_low_confidence_only():
    findings = [
        Finding("src", "quantum-vulnerable", "RSA (Shor-breakable)", location="a.py:1", confidence="low"),
        Finding("src", "quantum-vulnerable", "RSA (Shor-breakable)", location="b.py:1"),
    ]
    out = json.loads(report.format_sarif(Pack(id="pq", name="PQ"), findings))
    props = [r["properties"] for r in out["runs"][0]["results"]]
    assert props[0]["confidence"] == "low"
    assert "confidence" not in props[1]                 # high is the implicit default


@pytest.mark.parametrize(("detail", "name"), [
    ("X.509 certificate RSA-2048 — Shor-breakable", "RSA-2048"),
    ("private key EC (P-256) — Shor-breakable", "EC"),
    ("PKCS#12 certificate RSA-4096 — x", "PKCS#12 certificate RSA-4096"),   # only known prefixes strip
    ("RSA (Shor-breakable) — use ML-KEM", "RSA"),
    ("  ECDSA  ", "ECDSA"),
])
def test_algo_name(detail, name):
    assert report._algo_name(detail) == name


def test_cbom_groups_cert_and_key_by_clean_name():
    findings = [
        Finding("certs", "quantum-vulnerable", "X.509 certificate RSA-2048 — Shor-breakable", location="a.pem"),
        Finding("certs", "quantum-vulnerable", "private key RSA-2048 — Shor-breakable", location="a.key"),
    ]
    cbom = json.loads(report.format_cbom(findings))
    comps = [c for c in cbom["components"] if c.get("type") == "cryptographic-asset"]
    assert [c["name"] for c in comps] == ["RSA-2048"]
    assert [o["location"] for o in comps[0]["evidence"]["occurrences"]] == ["a.pem", "a.key"]
    assert comps[0]["cryptoProperties"]["assetType"] == "related-crypto-material"
