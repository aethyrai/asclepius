"""Coverage for the remaining `asclepius.cli` paths: signature/trust-key edge cases, policy fallback,
validate error handling, pq-scan/attest output variants, the
dashboard serve mode (loopback only, browser + server mocked at the boundary), the TUI entry point
(curses UI mocked), migrate/rollup/list-packs edge cases, and `main()` error handling.

Everything is offline: the only socket opened is a loopback server the test itself starts."""

from __future__ import annotations

import http.client
import http.server
import io
import json
import os
import runpy
import sys
import threading
from pathlib import Path

import pytest

from asclepius import cli, packs, rollup, signing

PACK_YAML = b"id: cov-pack\nname: Coverage\ncrypto_indicators:\n  - {id: rsa, name: RSA, patterns: ['rsa']}\n"
RSA_SRC = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
)


def _rsa_tree(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "app.py").write_text(RSA_SRC, encoding="utf-8")
    return root


@pytest.fixture
def no_policy(tmp_path, monkeypatch):
    """Run from an empty cwd so no repo-level policy file is auto-discovered."""
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    return cwd


# ---------------------------------------------------------------------------
# _signature_status: every outcome, called directly
# ---------------------------------------------------------------------------
def test_signature_status_without_trust_key(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "_resolve_trust_key", lambda _k: None)
    ok, why = cli._signature_status(tmp_path / "p.yaml", None)
    assert ok is False and "no trust key" in why


def test_signature_status_without_signature_file(tmp_path):
    pack = tmp_path / "p.yaml"
    pack.write_bytes(PACK_YAML)
    key = tmp_path / "k.pub"
    key.write_bytes(b"PUB")
    assert cli._signature_status(pack, str(key)) == (False, "no signature (p.yaml.sig)")


@pytest.mark.parametrize(("verdict", "expected"), [(True, (True, "valid")), (False, (False, "signature INVALID"))])
def test_signature_status_reports_the_verdict(tmp_path, monkeypatch, verdict, expected):
    pack = tmp_path / "p.yaml"
    pack.write_bytes(PACK_YAML)
    (tmp_path / "p.yaml.sig").write_bytes(b"SIG")
    key = tmp_path / "k.pub"
    key.write_bytes(b"PUB")
    monkeypatch.setattr(signing, "verify", lambda pub, data, sig: verdict)
    assert cli._signature_status(pack, str(key)) == expected


def test_signature_status_backend_error_fails_closed(tmp_path, monkeypatch):
    pack = tmp_path / "p.yaml"
    pack.write_bytes(PACK_YAML)
    (tmp_path / "p.yaml.sig").write_bytes(b"SIG")
    key = tmp_path / "k.pub"
    key.write_bytes(b"PUB")

    def boom(*_a):
        raise signing.SignatureError("no ML-DSA backend")

    monkeypatch.setattr(signing, "verify", boom)
    assert cli._signature_status(pack, str(key)) == (False, "no ML-DSA backend")


# ---------------------------------------------------------------------------
# _apply_gating: auto-discovered broken policy falls back (explicit one fails closed elsewhere)
# ---------------------------------------------------------------------------
def test_auto_discovered_broken_policy_fails_closed(tmp_path, monkeypatch, capsys):
    # a typo in a repo's .asclepius.yml used to fall back to defaults (for pq-scan: "never fail"),
    # silently switching gating off — it now fails closed exactly like an explicit --policy
    cwd = tmp_path / "repo"
    _rsa_tree(cwd)
    (cwd / ".asclepius.yml").write_text("fail_on: bogus-level\n", encoding="utf-8")
    monkeypatch.chdir(cwd)
    assert cli.main(["pq-scan", "."]) == 2
    assert "policy error" in capsys.readouterr().err
    assert cli.main(["pq-scan", ".", "--fail-on-vulnerable"]) == 2


# ---------------------------------------------------------------------------
# validate error paths
# ---------------------------------------------------------------------------
def test_validate_reports_yaml_error(tmp_path, capsys):
    bad = tmp_path / "bad.yaml"
    bad.write_text("id: [unclosed\n", encoding="utf-8")
    assert cli.main(["validate", str(bad)]) == 1
    assert "YAML error" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# pq-scan output variants
# ---------------------------------------------------------------------------
def test_pq_text_with_findings_discloses_unexamined_archives(tmp_path, capsys, no_policy):
    root = _rsa_tree(tmp_path / "proj")
    (root / "vendor.whl").write_bytes(b"PK\x03\x04")
    assert cli.main(["pq-scan", str(root)]) == 0
    out = capsys.readouterr().out
    assert "[VULNERABLE]" in out
    assert "archive(s)" in out and "NOT extracted" in out


def test_pq_scan_sarif(tmp_path, capsys, no_policy):
    root = _rsa_tree(tmp_path / "proj")
    assert cli.main(["pq-scan", str(root), "--format", "sarif", "--fail-on-vulnerable"]) == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["runs"][0]["results"]


# ---------------------------------------------------------------------------
# attestation dict + attest error paths
# ---------------------------------------------------------------------------
def test_attestation_unknown_framework_and_unreadable_public(tmp_path, capsys):
    root = _rsa_tree(tmp_path / "proj")
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    with pytest.raises(packs.PackError, match="unknown framework 'made-up-fw'"):
        cli._attestation_dict(pack, str(root), "made-up-fw", None)       # fail closed, no bare label
    att = cli._attestation_dict(pack, str(root), None, None)
    assert "framework" not in att and "controls" not in att and "signer" not in att
    assert att["quantum_ready"] is False
    # an explicitly requested --public key that can't be read fails closed (no silent unsigned id)
    with pytest.raises(signing.SignatureError, match="cannot read --public key"):
        cli._attestation_dict(pack, str(root), None, str(tmp_path / "missing.pub"))


def test_attest_unreadable_public_key_exits_2_and_writes_nothing(tmp_path, capsys):
    root = _rsa_tree(tmp_path / "proj")
    out = tmp_path / "att.json"
    rc = cli.main(["attest", str(root), "--secret", str(tmp_path / "k.sec"),
                   "--public", str(tmp_path / "missing.pub"), "-o", str(out)])
    assert rc == 2
    assert "cannot read --public key" in capsys.readouterr().err
    assert not out.exists()


def test_attest_backend_error_exits_2(tmp_path, monkeypatch, capsys):
    root = _rsa_tree(tmp_path / "proj")
    sec = tmp_path / "k.sec"
    sec.write_bytes(b"SEC")

    def boom(*_a):
        raise signing.SignatureError("no backend")

    monkeypatch.setattr(signing, "sign", boom)
    out = tmp_path / "att.json"
    assert cli.main(["attest", str(root), "--secret", str(sec), "-o", str(out)]) == 2
    assert "no backend" in capsys.readouterr().err
    assert not out.exists()


def test_attest_missing_secret_exits_2(tmp_path, capsys):
    root = _rsa_tree(tmp_path / "proj")
    out = tmp_path / "att.json"
    assert cli.main(["attest", str(root), "--secret", str(tmp_path / "nope.sec"), "-o", str(out)]) == 2
    assert "error:" in capsys.readouterr().err
    assert not out.exists()


# Regression: a malformed (wrong-length) ML-DSA secret key made dilithium raise ValueError, which
# escaped as a traceback with exit 1 — the "indicators found" code — instead of setup-failure 2.
def test_attest_malformed_secret_key_exits_2(tmp_path, capsys):
    pytest.importorskip("dilithium_py")
    root = _rsa_tree(tmp_path / "proj")
    sec = tmp_path / "bad.sec"
    sec.write_bytes(b"garbage")
    out = tmp_path / "att.json"
    assert cli.main(["attest", str(root), "--secret", str(sec), "-o", str(out)]) == 2
    assert "error:" in capsys.readouterr().err
    assert not out.exists()


def test_sign_malformed_secret_key_exits_2(tmp_path, capsys):
    pytest.importorskip("dilithium_py")
    pack = tmp_path / "p.yaml"
    pack.write_bytes(PACK_YAML)
    sec = tmp_path / "bad.sec"
    sec.write_bytes(b"garbage")
    assert cli.main(["sign", str(pack), "--secret", str(sec)]) == 2
    assert "error:" in capsys.readouterr().err
    assert not (tmp_path / "p.yaml.sig").exists()


def test_dashboard_build_malformed_secret_key_exits_2(tmp_path, capsys):
    pytest.importorskip("dilithium_py")
    root = _rsa_tree(tmp_path / "proj")
    sec = tmp_path / "bad.sec"
    sec.write_bytes(b"garbage")
    out = tmp_path / "site"
    assert cli.main(["dashboard", str(root), "--build", str(out), "--secret", str(sec)]) == 2
    assert "error:" in capsys.readouterr().err
    assert not (out / "attestation.json").exists()


# ---------------------------------------------------------------------------
# dashboard: build/serve error paths and a real loopback serve
# ---------------------------------------------------------------------------
def test_build_web_pack_missing_assets(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_web_assets_dir", lambda: tmp_path / "no-web")
    with pytest.raises(packs.PackError, match="dashboard assets not found"):
        cli._build_web_pack(tmp_path / "out", scan_path=None, pack=None, secret=None, public=None,
                            framework=None)


def test_dashboard_build_error_exits_2(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_web_assets_dir", lambda: tmp_path / "no-web")
    assert cli.main(["dashboard", "--no-scan", "--build", str(tmp_path / "out")]) == 2
    assert "dashboard assets not found" in capsys.readouterr().err


@pytest.fixture
def track_mkdtemp(monkeypatch):
    made: list[str] = []
    real = cli.tempfile.mkdtemp

    def mk(*a, **k):
        d = real(*a, **k)
        made.append(d)
        return d

    monkeypatch.setattr(cli.tempfile, "mkdtemp", mk)
    return made


def test_dashboard_serve_build_error_cleans_up(tmp_path, monkeypatch, capsys, track_mkdtemp):
    monkeypatch.setattr(cli, "_web_assets_dir", lambda: tmp_path / "no-web")
    assert cli.main(["dashboard", "--no-scan", "--no-open", "--port", "0"]) == 2
    assert "dashboard assets not found" in capsys.readouterr().err
    assert track_mkdtemp and not os.path.exists(track_mkdtemp[0])


def test_dashboard_serve_bind_error_exits_2(monkeypatch, capsys, track_mkdtemp):
    def refuse(*_a, **_k):
        raise OSError("address in use")

    import socketserver

    monkeypatch.setattr(socketserver.TCPServer, "server_bind", refuse)
    assert cli.main(["dashboard", "--no-scan", "--no-open", "--port", "0"]) == 2
    assert "cannot bind 127.0.0.1:0" in capsys.readouterr().err
    assert track_mkdtemp and not os.path.exists(track_mkdtemp[0])


def test_dashboard_serves_on_loopback_then_stops(tmp_path, monkeypatch, capsys, track_mkdtemp):
    """Real ThreadingHTTPServer on 127.0.0.1:0; the test fetches index.html over loopback, then
    simulates Ctrl-C. Verifies loopback bind, the served content, browser hand-off and cleanup."""
    fetched: dict = {}
    opened: list[str] = []

    class _Server(http.server.ThreadingHTTPServer):
        def serve_forever(self, poll_interval=0.05):
            fetched["bound"] = self.server_address[0]
            t = threading.Thread(target=super().serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", self.server_address[1], timeout=5)
                conn.request("GET", "/index.html")
                resp = conn.getresponse()
                fetched["status"], fetched["body"] = resp.status, resp.read()
                conn.close()
            finally:
                self.shutdown()
                t.join(5)
            raise KeyboardInterrupt

    class _ImmediateTimer:
        def __init__(self, _delay, fn):
            self.fn = fn

        def start(self):
            self.fn()

    monkeypatch.setattr(http.server, "ThreadingHTTPServer", _Server)
    monkeypatch.setattr(threading, "Timer", _ImmediateTimer)
    import webbrowser

    monkeypatch.setattr(webbrowser, "open", lambda url: opened.append(url))

    root = _rsa_tree(tmp_path / "proj")
    assert cli.main(["dashboard", str(root), "--port", "0"]) == 0
    err = capsys.readouterr().err
    assert fetched["bound"] == "127.0.0.1"
    assert fetched["status"] == 200 and b"<html" in fetched["body"].lower()
    assert f"real scan of {root}" in err
    assert "stopping dashboard" in err
    assert opened and opened[0].startswith("http://127.0.0.1:")
    assert track_mkdtemp and not os.path.exists(track_mkdtemp[0])


# ---------------------------------------------------------------------------
# estate scanning + TUI entry point (curses UI mocked)
# ---------------------------------------------------------------------------
def _estate(tmp_path: Path) -> Path:
    parent = tmp_path / "estate"
    for name in ("alpha", "beta"):
        repo = _rsa_tree(parent / name)
        (repo / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
    return parent


def test_scan_estate_tolerates_per_repo_failure(tmp_path, monkeypatch):
    parent = _estate(tmp_path)
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    real = cli._scan_result_json

    def flaky(p, path):
        if path.endswith("alpha"):
            raise RuntimeError("unreadable repo")
        return real(p, path)

    monkeypatch.setattr(cli, "_scan_result_json", flaky)
    res = cli._scan_estate(pack, str(parent))
    assert [r[0] for r in res] == ["alpha", "beta"]
    assert res[0][2] is None   # a failed scan is unknown (None), never an empty clean list
    assert res[1][2]  # beta still scanned


class _TTY(io.StringIO):
    def isatty(self):
        return True


def _force_tty(monkeypatch):
    # Called from the test BODY: pytest re-installs its capture streams when the call phase starts,
    # so a fixture-time swap would be undone. stderr (where cmd_tui reports) stays captured.
    monkeypatch.setattr(sys, "stdin", _TTY())
    monkeypatch.setattr(sys, "stdout", _TTY())


def test_tui_without_curses_exits_2(tmp_path, monkeypatch, capsys):
    _force_tty(monkeypatch)
    monkeypatch.setitem(sys.modules, "curses", None)
    assert cli.main(["tui", str(tmp_path)]) == 2
    assert "curses is unavailable" in capsys.readouterr().err


def test_tui_single_repo_builds_model(tmp_path, monkeypatch):
    _force_tty(monkeypatch)
    from asclepius import tui

    root = _rsa_tree(tmp_path / "proj")
    seen: dict = {}

    def fake_run(rescan, subject):
        seen["subject"] = subject
        seen["model"] = rescan()
        return 0

    monkeypatch.setattr(tui, "run", fake_run)
    assert cli.main(["tui", str(root), "--framework", "nist-800-53"]) == 0
    assert seen["subject"] == os.path.abspath(str(root))
    assert isinstance(seen["model"], dict) and seen["model"]


def test_tui_estate_builds_estate_model(tmp_path, monkeypatch):
    _force_tty(monkeypatch)
    from asclepius import tui

    parent = _estate(tmp_path)
    calls: list = []
    monkeypatch.setattr(tui, "build_estate_model", lambda rows: calls.append(rows) or {"estate": True})
    monkeypatch.setattr(tui, "run", lambda rescan, subject: 0 if rescan() == {"estate": True} else 9)
    assert cli.main(["tui", str(parent)]) == 0
    assert [r[0] for r in calls[0]] == ["alpha", "beta"]


@pytest.mark.parametrize(("exc", "code"), [(KeyboardInterrupt, 130), (RuntimeError("curses blew up"), 2)])
def test_tui_run_exceptions(tmp_path, monkeypatch, capsys, exc, code):
    _force_tty(monkeypatch)
    from asclepius import tui

    def raiser(*_a, **_k):
        raise exc

    monkeypatch.setattr(tui, "run", raiser)
    assert cli.main(["tui", str(tmp_path)]) == code
    if code == 2:
        assert "tui error: curses blew up" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# migrate / rollup / list-packs
# ---------------------------------------------------------------------------
def test_migrate_reports_non_actionable_mentions(tmp_path, capsys):
    root = _rsa_tree(tmp_path / "proj")
    (root / "tests").mkdir()
    (root / "tests" / "test_keys.py").write_text(RSA_SRC, encoding="utf-8")
    out = tmp_path / "plan"
    assert cli.main(["migrate", str(root), "-o", str(out)]) == 0
    err = capsys.readouterr().err
    assert "non-actionable mention(s)" in err
    assert (out / "MIGRATION_PLAN.md").is_file()


def test_migrate_write_error_exits_2(tmp_path, monkeypatch, capsys):
    from asclepius import migrate

    def boom(*_a, **_k):
        raise OSError("disk full")

    monkeypatch.setattr(migrate, "write_migration", boom)
    root = _rsa_tree(tmp_path / "proj")
    assert cli.main(["migrate", str(root), "-o", str(tmp_path / "plan")]) == 2
    assert "disk full" in capsys.readouterr().err


def test_rollup_warns_when_truncated(tmp_path, monkeypatch, capsys):
    res = {"tool": "asclepius", "pack": "pq-readiness", "targets_scanned": ["codebase"], "indicators_found": 2,
           "clean": False, "findings": [{"severity": "low", "category": "quantum-weakened"},
                                        {"severity": "low", "category": "quantum-safe"}]}
    f = tmp_path / "r.json"
    f.write_text(json.dumps(res), encoding="utf-8")
    monkeypatch.setattr(rollup, "_MAX_FINDINGS", 1)
    assert cli.main(["rollup", str(f)]) == 0  # only low-severity: not a failing indicator
    assert "coverage was capped (truncated)" in capsys.readouterr().err


def test_list_packs_marks_invalid_pack(tmp_path, monkeypatch, capsys):
    bad = tmp_path / "broken.yaml"
    bad.write_text("not: [a, valid pack\n", encoding="utf-8")
    good = packs.resolve_pack("pq-readiness")
    monkeypatch.setattr(packs, "list_builtin_packs", lambda: [good, bad])
    assert cli.main(["list-packs"]) == 0
    out = capsys.readouterr().out
    assert "pq-readiness" in out
    assert "broken" in out and "(invalid)" in out


# ---------------------------------------------------------------------------
# main(): bootstrap failure, PackError mapping, module entry point
# ---------------------------------------------------------------------------
def test_main_bootstrap_failure_exits_2(monkeypatch, capsys):
    from asclepius import _bootstrap

    def boom():
        raise RuntimeError("cannot extract bundled packs")

    monkeypatch.setattr(_bootstrap, "ensure_bundled_data", boom)
    assert cli.main(["list-packs"]) == 2
    assert "cannot extract bundled packs" in capsys.readouterr().err


def test_main_maps_pack_error_to_exit_2(tmp_path, capsys):
    assert cli.main(["pq-scan", str(tmp_path), "--pack", "definitely-not-a-pack"]) == 2
    assert "pack not found" in capsys.readouterr().err


def test_module_entry_point(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["asc", "list-packs"])
    with pytest.warns(RuntimeWarning), pytest.raises(SystemExit) as ei:  # runpy warns: already imported
        runpy.run_module("asclepius.cli", run_name="__main__")
    assert ei.value.code == 0
    assert "pq-readiness" in capsys.readouterr().out
