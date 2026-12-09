"""Fail-closed scan targets (release blocker found in the v0.1.0 audit).

A missing path, a file, or an unreadable directory used to walk nothing and report CLEAN (exit 0) —
and `asc attest` SIGNED `quantum_ready: true` over it. Unreadable paths inside a tree were skipped
silently. Now: an unscannable target is exit 2, and unreadable paths are disclosed, gate as exit 2,
and block a readiness claim.
"""

from __future__ import annotations

import http.client
import json
import os
import subprocess
import threading
from pathlib import Path

import pytest

from asclepius import cli, engine, packs

_RSA = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\n"
needs_nonroot = pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0,
                                   reason="root can read mode-000 paths")


@pytest.fixture
def unlistable(tmp_path):
    d = tmp_path / "locked"
    d.mkdir()
    (d / "keys.py").write_text(_RSA)
    d.chmod(0)
    yield d
    d.chmod(0o755)


# --- unscannable targets are exit 2 -----------------------------------------------------------------


@pytest.mark.parametrize("cmd", [
    ["pq-scan", "{p}", "--fail-on-vulnerable"],
    ["pq-scan", "{p}"],
    ["attest", "{p}", "--secret", "{secret}"],
    ["dashboard", "{p}", "--build", "{out}"],
    ["migrate", "{p}", "-o", "{out}"],
])
def test_missing_and_file_targets_exit_2(tmp_path, capsys, cmd):
    f = tmp_path / "app.py"
    f.write_text(_RSA)
    for target in (tmp_path / "nope", f):
        argv = [a.format(p=target, secret=tmp_path / "k.sec", out=tmp_path / "out") for a in cmd]
        assert cli.main(argv) == 2, argv
        assert "error" in capsys.readouterr().err.lower()
    assert not (tmp_path / "out" / "results.json").exists()


@needs_nonroot
def test_unlistable_target_exits_2(unlistable, capsys):
    assert cli.main(["pq-scan", str(unlistable), "--fail-on-vulnerable"]) == 2
    assert "cannot read scan path" in capsys.readouterr().err


def test_tui_refuses_missing_target(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    assert cli.main(["tui", str(tmp_path / "nope")]) == 2
    assert "does not exist" in capsys.readouterr().err


def test_attest_on_missing_path_writes_nothing(tmp_path):
    out = tmp_path / "a.json"
    assert cli.main(["attest", str(tmp_path / "nope"), "--secret", str(tmp_path / "k"), "-o", str(out)]) == 2
    assert not out.exists()


# --- unreadable paths INSIDE a tree are disclosed and never "clean" ------------------------------


@needs_nonroot
def test_unreadable_paths_counted(tmp_path, unlistable):
    f = tmp_path / "secret.py"
    f.write_text(_RSA)
    f.chmod(0)
    try:
        count, sample = engine.unreadable_paths([str(tmp_path)])
        assert count == 2
        assert sample == sorted([str(f.resolve()), str(unlistable.resolve())])
    finally:
        f.chmod(0o644)


def test_unreadable_paths_ignores_symlinks_and_respects_pruning_and_depth(tmp_path, monkeypatch):
    (tmp_path / "dangling").symlink_to(tmp_path / "missing")      # skipped by design, not "unreadable"
    (tmp_path / "node_modules").mkdir()                            # pruned like the crypto walk
    count, _ = engine.unreadable_paths([str(tmp_path), str(tmp_path / "not-a-dir")])
    assert count == 0
    monkeypatch.setattr(engine, "_CRYPTO_MAX_DEPTH", 1)
    deep = tmp_path / "a" / "b"
    deep.mkdir(parents=True)
    monkeypatch.setattr(engine.os, "access", lambda *_a, **_k: False)
    (tmp_path / "a" / "x.py").write_text("")
    (deep / "y.py").write_text("")                                 # below the depth bound: not walked
    count, sample = engine.unreadable_paths([str(tmp_path)])
    assert [Path(s).name for s in sample] == ["x.py"] and count == 1


def test_unreadable_paths_records_stat_errors(tmp_path, monkeypatch):
    (tmp_path / "f.py").write_text("")

    class Boom:
        name, path = "f.py", str(tmp_path / "f.py")

        def is_dir(self, follow_symlinks=True):
            raise OSError("gone")

    monkeypatch.setattr(engine.os, "scandir", lambda _d: [Boom()])
    assert engine.unreadable_paths([str(tmp_path)]) == (1, [str(tmp_path / "f.py")])


@needs_nonroot
def test_pq_scan_discloses_unreadable_and_gates_exit_2(tmp_path, unlistable, capsys):
    (tmp_path / "ok.py").write_text("print('hello')\n")
    assert cli.main(["pq-scan", str(tmp_path)]) == 0                 # advisory: disclosed, not failed
    assert "could not be read and were NOT scanned" in capsys.readouterr().err
    assert cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable"]) == 2  # gating: can't certify
    capsys.readouterr()
    assert cli.main(["pq-scan", str(tmp_path), "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["coverage"]["unreadable_paths"] == 1 and len(data["unreadable"]) == 1
    assert data["clean"] is False                                     # advisory, but never "clean"


@needs_nonroot
def test_attestation_unreadable_blocks_quantum_ready(tmp_path, unlistable):
    (tmp_path / "ok.py").write_text("print('hello')\n")
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    att = cli._attestation_dict(pack, str(tmp_path), None, None)
    assert att["summary"]["quantum_vulnerable"] == 0
    assert att["quantum_ready"] is False
    assert att["coverage"]["unreadable_paths"] == 1
    assert att["coverage"]["unreadable_sample"] == [str(unlistable.resolve())]


def test_attestation_clean_tree_is_still_quantum_ready(tmp_path):
    (tmp_path / "ok.py").write_text("print('hello')\n")
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    att = cli._attestation_dict(pack, str(tmp_path), None, None)
    assert att["quantum_ready"] is True and att["coverage"]["unreadable_paths"] == 0


# --- write failures are setup failures (exit 2), not tracebacks (exit 1) ----------------------------


def test_unwritable_output_path_exits_2(tmp_path, capsys):
    rc = cli.main(["keygen", "--secret-out", str(tmp_path / "no" / "k.sec"),
                   "--public-out", str(tmp_path / "no" / "k.pub")])
    assert rc == 2
    assert "error:" in capsys.readouterr().err


# --- dashboard: DNS-rebinding guard + IPv6 loopback ---------------------------------------------------


def _serve(monkeypatch, host: str):
    """Run `asc dashboard` serve mode in a thread; return (port, stop)."""
    started, holder = threading.Event(), {}

    import http.server as hs
    real_forever = hs.ThreadingHTTPServer.serve_forever

    def fake_forever(self, *a, **k):
        holder["httpd"] = self
        started.set()
        real_forever(self, *a, **k)

    monkeypatch.setattr(hs.ThreadingHTTPServer, "serve_forever", fake_forever)
    t = threading.Thread(target=cli.main, args=(["dashboard", "--no-scan", "--no-open", "--host", host,
                                                 "--port", "0"],), daemon=True)
    t.start()
    assert started.wait(10), "dashboard did not start"
    httpd = holder["httpd"]
    real_shutdown = httpd.shutdown

    def shutdown_and_wait():
        real_shutdown()
        t.join(10)  # let cmd_dashboard's `finally` remove its staged temp dir

    httpd.shutdown = shutdown_and_wait
    return httpd


def _get(host: str, port: int, header_host: str, method: str = "GET") -> int:
    conn = http.client.HTTPConnection(host, port, timeout=5)
    conn.putrequest(method, "/index.html", skip_host=True)
    conn.putheader("Host", header_host)
    conn.endheaders()
    status = conn.getresponse().status
    conn.close()
    return status


def test_dashboard_rejects_rebound_host_header(monkeypatch):
    httpd = _serve(monkeypatch, "127.0.0.1")
    port = httpd.server_address[1]
    try:
        assert _get("127.0.0.1", port, f"127.0.0.1:{port}") == 200
        assert _get("127.0.0.1", port, f"localhost:{port}") == 200
        assert _get("127.0.0.1", port, f"attacker.example:{port}") == 421   # DNS rebinding
        assert _get("127.0.0.1", port, "") == 421
        assert _get("127.0.0.1", port, f"127.0.0.1:{port}", "HEAD") == 200
        assert _get("127.0.0.1", port, f"attacker.example:{port}", "HEAD") == 421
    finally:
        httpd.shutdown()


@pytest.mark.skipif(not __import__("socket").has_ipv6, reason="no IPv6")
def test_dashboard_binds_ipv6_loopback(monkeypatch):
    try:
        httpd = _serve(monkeypatch, "::1")
    except AssertionError:
        pytest.skip("IPv6 loopback not configured on this host")
    port = httpd.server_address[1]
    try:
        assert _get("::1", port, f"[::1]:{port}") == 200
        assert _get("::1", port, f"evil:{port}") == 421
    finally:
        httpd.shutdown()


# --- SIGTERM runs cleanup (temp dirs with scan results are not left behind) -------------------------


def test_sigterm_becomes_systemexit_so_cleanup_runs(monkeypatch):
    import signal

    monkeypatch.setattr(signal, "getsignal", lambda _s: signal.SIG_DFL)
    installed = {}
    monkeypatch.setattr(signal, "signal", lambda s, h: installed.setdefault(s, h))
    cli._exit_cleanly_on_sigterm()
    with pytest.raises(SystemExit) as e:
        installed[signal.SIGTERM](signal.SIGTERM, None)
    assert e.value.code == 128 + signal.SIGTERM


def test_sigterm_handler_respects_existing_handler_and_threads(monkeypatch):
    import signal

    calls = []
    monkeypatch.setattr(signal, "signal", lambda *a: calls.append(a))
    monkeypatch.setattr(signal, "getsignal", lambda _s: signal.SIG_IGN)   # someone else's handler
    cli._exit_cleanly_on_sigterm()
    t = threading.Thread(target=cli._exit_cleanly_on_sigterm)             # not the main thread
    monkeypatch.setattr(signal, "getsignal", lambda _s: signal.SIG_DFL)
    t.start()
    t.join()
    assert calls == []


@pytest.mark.skipif(not hasattr(os, "kill"), reason="POSIX signals")
def test_sigterm_on_a_real_dashboard_removes_its_temp_dir(tmp_path):
    import signal
    import sys
    import time

    env = dict(os.environ, TMPDIR=str(tmp_path), PYTHONFAULTHANDLER="1")  # SIGABRT dumps thread stacks
    # the child gets DEFAULT SIGTERM handling: a CI runner may start us with SIGTERM ignored, and an
    # inherited "ignore" is deliberately respected by asclepius (like nohup) — not what's tested here
    p = subprocess.Popen([sys.executable, "-m", "asclepius", "dashboard", "--no-scan", "--no-open", "--port", "0"],
                         stderr=subprocess.PIPE, text=True, env=env,
                         preexec_fn=lambda: signal.signal(signal.SIGTERM, signal.SIG_DFL))
    try:
        deadline = time.time() + 20
        while time.time() < deadline and not list(tmp_path.glob("asclepius-dashboard-*")):
            time.sleep(0.1)
        assert list(tmp_path.glob("asclepius-dashboard-*")), "dashboard never staged its files"
        time.sleep(0.5)
        p.send_signal(signal.SIGTERM)
        try:
            p.wait(timeout=20)
        except subprocess.TimeoutExpired:
            p.send_signal(signal.SIGABRT)  # faulthandler: where is it stuck?
            _out, err = p.communicate(timeout=20)
            pytest.fail(f"dashboard ignored SIGTERM; thread stacks:\n{err}")
    finally:
        if p.poll() is None:
            p.kill()
    assert not list(tmp_path.glob("asclepius-dashboard-*")), "temp dir left behind after SIGTERM"


def test_dashboard_bind_does_no_dns_lookup(monkeypatch):
    # HTTPServer.server_bind calls socket.getfqdn() (reverse DNS): egress from an offline tool, and it
    # hung startup on a CI runner. Binding must not touch the resolver at all.
    import socket

    def no_dns(*_a, **_k):
        raise AssertionError("the dashboard performed a DNS lookup")

    monkeypatch.setattr(socket, "getfqdn", no_dns)
    monkeypatch.setattr(socket, "gethostbyaddr", no_dns)
    httpd = _serve(monkeypatch, "127.0.0.1")
    try:
        assert httpd.server_name == "127.0.0.1"
        assert _get("127.0.0.1", httpd.server_address[1], "127.0.0.1") == 200
    finally:
        httpd.shutdown()
