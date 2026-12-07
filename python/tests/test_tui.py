"""Tests for the TUI's pure logic (build_model) and the no-TTY guard.

The curses rendering needs a terminal, so it's exercised by a separate PTY smoke test, not here;
these cover the data model both views render from, and that `asc tui` fails cleanly without a TTY.
"""

from __future__ import annotations

from asclepius import cli, tui


def _findings():
    return [
        {"category": "quantum-vulnerable", "detail": "RSA (Shor-breakable) — use ML-KEM / ML-DSA",
         "location": "tls/edge.py:3"},
        {"category": "quantum-vulnerable", "detail": "Elliptic-curve crypto (ECDSA — Shor) — use ML-DSA",
         "location": "id/a.go:2"},
        {"category": "quantum-vulnerable", "detail": "Elliptic-curve crypto (ECDSA — Shor) — use ML-DSA",
         "location": "id/b.go:9"},  # same primitive, 2nd occurrence
        {"category": "quantum-weakened", "detail": "Weak/legacy symmetric (AES-128) — use AES-256-GCM",
         "location": "tel/x.py:1"},
        {"category": "quantum-safe", "detail": "ML-KEM / Kyber (FIPS 203) — already migration-ready",
         "location": "kex/k.py:2"},
        {"category": "quantum-dependency", "detail": "cryptography (classical crypto)",
         "location": "requirements.txt:1", "ecosystem": "pypi"},
    ]


def test_build_model_groups_and_counts():
    m = tui.build_model(_findings(), attestation=None)
    assert m["counts"] == {"shor": 2, "grover": 1, "safe": 1, "dep": 1}
    # the two ECDSA findings collapse into ONE asset with two occurrences
    ecc = next(a for a in m["assets"] if a["family"] == "ECC")
    assert ecc["count"] == 2 and len(ecc["occ"]) == 2
    assert sorted(ecc["modlist"]) == ["id"]
    # transition % = safe / (vuln+weak+safe) = 1/4
    assert m["transition"] == 25


def test_build_model_exposure_ranks_shor_first():
    m = tui.build_model(_findings(), attestation=None)
    # exposure = vulnerable + weakened; Shor-breakable rows come before Grover-weakened
    risks = [a["risk"] for a in m["exposure"]]
    assert risks[0] == "shor" and risks[-1] == "grover"
    # safe/dependency assets are NOT in the exposure queue
    assert all(a["risk"] in ("shor", "grover") for a in m["exposure"])


def test_build_model_targets_follow_cnsa():
    m = tui.build_model(_findings(), attestation=None)
    fam_target = {a["family"]: a["target"] for a in m["assets"]}
    assert "ML-KEM" in fam_target["RSA"] and "ML-DSA" in fam_target["RSA"]
    assert fam_target["Symmetric"] == "AES-256-GCM"


def test_build_model_handles_empty():
    m = tui.build_model([], attestation=None)
    assert m["counts"] == {"shor": 0, "grover": 0, "safe": 0, "dep": 0}
    assert m["exposure"] == [] and m["transition"] == 0


def test_tui_requires_a_tty(capsys):
    # pytest has no controlling TTY, so `asc tui` must refuse cleanly (not crash curses).
    rc = cli.main(["tui", "."])
    assert rc == 2
    assert "tty" in capsys.readouterr().err.lower()


def test_build_estate_model_rolls_up_and_sorts():
    a = [{"category": "quantum-vulnerable", "detail": "RSA (Shor)", "location": "a/x.py:1"}]
    b = [{"category": "quantum-safe", "detail": "ML-KEM / Kyber (FIPS 203)", "location": "b/k.py:2"},
         {"category": "quantum-vulnerable", "detail": "Elliptic-curve crypto (ECDSA)", "location": "b/y.go:3"}]
    clean = [{"category": "quantum-safe", "detail": "ML-DSA / Dilithium (FIPS 204)", "location": "c/s.rs:1"}]
    m = tui.build_estate_model([("repo-a", "/p/a", a), ("repo-b", "/p/b", b), ("repo-clean", "/p/c", clean)])
    assert m["is_estate"] is True
    assert m["counts"] == {"shor": 2, "grover": 0, "safe": 2, "dep": 0}
    # most-at-risk repos sort first; the fully-migrated repo sinks to the bottom
    assert m["repos"][-1]["repo_name"] == "repo-clean"
    assert m["repos"][-1]["transition"] == 100
    assert all("repo_name" in r and "exposure" in r for r in m["repos"])  # each is a full drillable model
