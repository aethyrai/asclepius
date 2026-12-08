"""Serving the dashboard (issue #28): one list of web files, a strict handler, `--serve DIR`.

The page holds the crypto inventory of a system. The handler serves an allow-list of names from one
directory, to the loopback host, with headers that stop every request to another origin."""
import contextlib
import fnmatch
import hashlib
import http.client
import http.server
import json
import os
import re
import threading
import zipfile
from pathlib import Path

import pytest

from asclepius import _bootstrap, cli, ownreports, packs

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
ROOT = Path(__file__).resolve().parents[2]
WEB = Path(cli.__file__).resolve().parent / "web"
RSA = "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
       "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'")


@pytest.fixture
def built(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text(RSA)
    out = tmp_path / "site"
    assert cli.main(["dashboard", str(src), "--build", str(out), "--no-open"]) == 0
    return out


@contextlib.contextmanager
def _server(directory, host="127.0.0.1", allowed=None):
    handler = cli._web_handler(Path(directory), host, allowed or frozenset(cli.WEB_RUNTIME + cli.WEB_DATA))
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()
        thread.join(5)
        httpd.server_close()


def _req(port, path, method="GET", host=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(method, path, headers={"Host": host} if host is not None else {})
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, dict(resp.getheaders()), body


# --- one list of web files ------------------------------------------------------------------------
def test_web_files_registered_everywhere():
    shipped = {p.name for p in WEB.iterdir() if p.is_file() and not p.name.endswith(".sample.json")
               and p.name != "README.md"}
    assert set(cli.WEB_RUNTIME) == shipped and cli.WEB_RUNTIME[0] == "index.html"
    assert shipped <= set(cli._own_assets())
    for name in cli.WEB_RUNTIME:
        assert os.path.splitext(name)[1] in _bootstrap._WEB_SUFFIXES, name
    for toml in (ROOT / "python" / "pyproject.toml", ROOT / "pyproject.toml"):
        globs = re.findall(r'"(web/[^"]+)"', toml.read_text())
        for name in cli.WEB_RUNTIME:
            assert any(fnmatch.fnmatch("web/" + name, g) for g in globs), (toml, name)
        for suffix in _bootstrap._WEB_SUFFIXES:
            assert f"web/*{suffix}" in globs, (toml, suffix)
    assert cli.WEB_DATA == ("results.json", "attestation.json", "attestation.json.sig", "attestation.cbom.json",
                            "migration.json")


def test_bootstrap_extracts_new_suffixes_and_refuses_others(tmp_path, monkeypatch):
    assert _bootstrap._WEB_SUFFIXES == (".html", ".js", ".json", ".css", ".woff2", ".txt")
    archive = tmp_path / "a.pyz"
    with zipfile.ZipFile(archive, "w") as z:
        for name in ("index.html", "app.js", "s.json", "tokens.css", "font.woff2", "OFL.txt", "x.sh", "evil.py",
                     "README.md", "sub/b.js"):
            z.writestr("asclepius/web/" + name, b"x")
    monkeypatch.setattr(_bootstrap, "files", lambda _pkg: zipfile.Path(archive, "asclepius/"))
    monkeypatch.setattr(_bootstrap, "_extracted_web_dir", None)
    web = _bootstrap.extract_web_assets()
    assert sorted(p.name for p in web.iterdir()) == ["OFL.txt", "app.js", "font.woff2", "index.html", "s.json",
                                                     "tokens.css"]


# --- the handler ----------------------------------------------------------------------------------
def test_handler_sends_security_headers_and_types(tmp_path):
    for name, body in (("index.html", b"<html>"), ("app.js", b"1"), ("a.css", b"a{}"), ("f.woff2", b"\0"),
                       ("results.json", b"{}"), ("n.txt", b"t"), ("attestation.json.sig", b"\1")):
        (tmp_path / name).write_bytes(body)
    allowed = frozenset(p.name for p in tmp_path.iterdir())
    with _server(tmp_path, allowed=allowed) as port:
        status, headers, body = _req(port, "/")
        assert status == 200 and body == b"<html>" and headers["Content-Type"] == "text/html; charset=utf-8"
        assert headers["Content-Security-Policy"] == CSP == cli.WEB_CSP
        assert headers["X-Content-Type-Options"] == "nosniff" and headers["Referrer-Policy"] == "no-referrer"
        assert headers["Cache-Control"] == "no-store" and headers["Content-Length"] == "6"
        types = {n: _req(port, "/" + n)[1]["Content-Type"] for n in allowed}
        assert types["app.js"] == "text/javascript; charset=utf-8" and types["a.css"] == "text/css; charset=utf-8"
        assert types["f.woff2"] == "font/woff2" and types["results.json"] == "application/json"
        assert types["n.txt"] == "text/plain; charset=utf-8"
        assert types["attestation.json.sig"] == "application/octet-stream"
        assert _req(port, "/app.js?v=1#x")[0] == 200                       # a query does not change the name
        # an error answer has the headers too
        status, headers, _ = _req(port, "/nope")
        assert status == 404 and headers["Content-Security-Policy"] == CSP
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert "Server" not in headers or "Python" not in headers["Server"]


def test_serve_404_for_unlisted_name_symlink_and_directory_listing(built, tmp_path):
    (built / "notes.txt").write_text("private")                             # not in the allow-list
    (built / "sub").mkdir()
    (built / "sub" / "app.js").write_text("1")
    secret = tmp_path / "secret.json"
    secret.write_text('{"k": 1}')
    (built / "attestation.json").symlink_to(secret)                         # a listed name, a symbolic link
    (built / "attestation.cbom.json").mkdir()                               # a listed name, a directory
    with _server(built) as port:
        assert _req(port, "/index.html")[0] == 200 and _req(port, "/results.json")[0] == 200
        assert _req(port, "/migration.json")[0] == 200
        for path in ("/notes.txt", "/sub/", "/sub/app.js", "/sub", "/attestation.json", "/attestation.cbom.json",
                     "/../secret.json", "/%2e%2e/secret.json", "/.", "//sub/app.js", "/index.html/",
                     "/attestation.json.sig", "/INDEX.HTML", "/index.html%00.txt"):
            status, _h, body = _req(port, path)
            assert status == 404, path
            assert b"private" not in body and b'"k"' not in body
        status, _h, body = _req(port, "/sub/")
        assert b"app.js" not in body                                        # no directory listing


def test_serve_get_head_only_size_cap(built, monkeypatch):
    with _server(built) as port:
        status, headers, body = _req(port, "/index.html", method="HEAD")
        assert status == 200 and body == b"" and int(headers["Content-Length"]) == (built / "index.html").stat().st_size
        for method in ("POST", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE"):
            assert _req(port, "/index.html", method=method)[0] in (405, 501), method
        monkeypatch.setattr(cli, "_WEB_MAX_FILE", 10)
        assert _req(port, "/index.html")[0] == 404                          # over the size cap: not served
    assert cli._WEB_MAX_FILE == 10


def test_handler_answers_only_its_own_host_name(built):
    with _server(built) as port:
        assert _req(port, "/index.html", host=f"127.0.0.1:{port}")[0] == 200
        assert _req(port, "/index.html", host="localhost")[0] == 200
        assert _req(port, "/index.html", host=f"[::1]:{port}")[0] == 200
        for host in ("evil.example", f"evil.example:{port}", "127.0.0.1.evil.example", ""):
            assert _req(port, "/results.json", host=host)[0] == 421, host
    with _server(built, host="Box.Local") as port:
        assert _req(port, "/index.html", host="box.local:1")[0] == 200


# --- --serve DIR ----------------------------------------------------------------------------------
def test_serve_refuses_dir_without_index_or_with_changed_asset(built, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli, "_load_for", lambda _a: pytest.fail("--serve needs no rule pack"))
    monkeypatch.setattr(cli, "_pq_scan", lambda *a, **k: pytest.fail("--serve makes no scan"))

    def refused(directory):
        capsys.readouterr()
        assert cli.main(["dashboard", "--serve", str(directory), "--no-open", "--port", "0"]) == 2
        err = capsys.readouterr().err
        assert err.count("\n") == 1 and err.startswith("error: ")
        return err

    assert "is not a directory" in refused(tmp_path / "missing")
    empty = tmp_path / "empty"
    empty.mkdir()
    assert "no index.html" in refused(empty)
    assert "a symbolic link" in refused(_linked(built, tmp_path))
    (built / "app.js").write_text("alert(1)")
    err = refused(built)
    assert "app.js is not the file of this asclepius" in err and "another version" in err
    assert f"(the build is of version {cli.__version__})" in err
    (built / "results.json").write_text("not json")
    assert "(the build is of version" not in refused(built)
    (built / "index.html").write_text("<html>changed")
    assert "index.html is not the file of this asclepius" in refused(built)
    assert "--build and --serve" in _both(tmp_path, capsys)


def _linked(built, tmp_path):
    other = tmp_path / "linked"
    other.mkdir()
    (other / "index.html").symlink_to(built / "index.html")
    return other


def _both(tmp_path, capsys):
    capsys.readouterr()
    assert cli.main(["dashboard", "--serve", str(tmp_path), "--build", str(tmp_path / "x")]) == 2
    return capsys.readouterr().err


def test_serve_keeps_loopback_insecure_and_host_rules(built, capsys):
    assert cli.main(["dashboard", "--serve", str(built), "--host", "0.0.0.0", "--no-open"]) == 2  # noqa: S104
    assert "refusing to bind non-loopback host" in capsys.readouterr().err


def test_a_build_without_one_web_file_is_served_and_the_rest_is_checked(built):
    assert cli._serve_refusal(built) is None
    (built / "sample-data.js").unlink()                 # absent: nothing to check, and a request gets 404
    assert cli._serve_refusal(built) is None
    with _server(built) as port:
        assert _req(port, "/sample-data.js")[0] == 404 and _req(port, "/")[0] == 200


def test_serve_serves_the_build_and_writes_nothing(built, monkeypatch, capsys):
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in built.iterdir()}
    seen: dict = {}

    class _Server(http.server.ThreadingHTTPServer):
        def serve_forever(self, poll_interval=0.05):
            t = threading.Thread(target=super().serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            t.start()
            try:
                port = self.server_address[1]
                seen["index"] = _req(port, "/")
                seen["results"] = _req(port, "/results.json")
                seen["other"] = _req(port, "/results.json", host="evil.example")
            finally:
                self.shutdown()
                t.join(5)
            raise KeyboardInterrupt

    monkeypatch.setattr(http.server, "ThreadingHTTPServer", _Server)
    monkeypatch.setattr(cli, "_load_for", lambda _a: pytest.fail("--serve needs no rule pack"))
    monkeypatch.setattr(cli.tempfile, "mkdtemp", lambda *a, **k: pytest.fail("--serve writes no file"))
    assert cli.main(["dashboard", "--serve", str(built), "--no-open", "--port", "0"]) == 0
    assert seen["index"][0] == 200 and seen["index"][1]["Content-Security-Policy"] == CSP
    assert json.loads(seen["results"][2])["tool"] == "asclepius" and seen["other"][0] == 421
    assert f"serving the build in {built}" in capsys.readouterr().err
    assert {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in built.iterdir()} == before
    assert built.is_dir()                                                   # the directory is NOT removed


def test_build_message_names_serve_not_file_url(tmp_path, capsys):
    out = tmp_path / "site"
    assert cli.main(["dashboard", "--no-scan", "--build", str(out)]) == 0
    err = capsys.readouterr().err
    assert f"asc dashboard --serve {out}" in err
    assert "file://" not in err and "any static server" not in err
    for doc in (ROOT / "README.md", WEB / "README.md"):
        text = " ".join(doc.read_text().split())
        assert "asc dashboard --serve" in text, doc
        assert "any static server" not in text and "file://" not in text and "http.server" not in text, doc
    assert "another version" in " ".join((WEB / "README.md").read_text().split())


# --- own output, by bytes -------------------------------------------------------------------------
def test_scan_of_build_dir_reports_no_dashboard_file(tmp_path, capsys):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text(RSA)
    assert cli.main(["dashboard", str(src), "--build", str(src / "dash"), "--no-open"]) == 0
    capsys.readouterr()
    assert cli.main(["pq-scan", str(src), "--format", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert {os.path.basename(f["location"].rsplit(":", 1)[0]) for f in out["findings"]} == {"a.py"}
    skipped = {os.path.basename(p) for p in ownreports.own_report_files(str(src), cli._own_assets())}
    assert set(cli.WEB_RUNTIME) | {"results.json", "migration.json"} == skipped
    # a build OUTSIDE the scanned tree: its web files are still own output by their bytes
    alone = tmp_path / "alone"
    assert cli.main(["dashboard", str(src), "--build", str(alone), "--no-open"]) == 0
    capsys.readouterr()
    assert cli.main(["pq-scan", str(alone), "--format", "json"]) == 0
    names = {os.path.basename(f["location"].rsplit(":", 1)[0]) for f in json.loads(capsys.readouterr().out)["findings"]}
    assert not names & set(cli.WEB_RUNTIME)


@pytest.mark.parametrize("name", ["model.js", "app.js", "route.js", "index.html", "sample-data.js"])
def test_user_file_named_like_a_web_asset_is_still_scanned(tmp_path, capsys, name):
    (tmp_path / name).write_text("const k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n")
    assert cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable", "--format", "json"]) == 1
    assert any(name in f["location"] for f in json.loads(capsys.readouterr().out)["findings"])


# --- the sample -----------------------------------------------------------------------------------
def test_sample_has_source_relevance_and_no_temp_path():
    text = (WEB / "sample-data.js").read_text()
    for bad in ("/tmp/", "/var/folders/", "/home/", "/Users/", "pytest-of-"):
        assert bad not in text, bad
    assert text.count("export const ASC_SAMPLE = ") == 1 and "window.ASC_SAMPLE" not in text   # an ES module
    sample = json.loads(text.split("export const ASC_SAMPLE = ", 1)[1].rsplit(";", 1)[0])
    relevance = {f.get("relevance") for f in sample["result"]["findings"]}
    assert "source" in relevance and "test" not in relevance
    assert sample["result"]["coverage"] == sample["attestation"]["coverage"]
    assert sample["attestation"]["subject"]["path"] == "quantum-estate"
    assert json.loads((WEB / "results.sample.json").read_text()) == sample["result"]


def test_serve_refuses_a_data_file_that_is_a_link_or_not_a_regular_file(built, tmp_path, capsys):
    """A listed DATA name that the handler will not serve is a refusal at start, with the reason: a
    page with no plan and no message is worse (review V1)."""
    outside = tmp_path / "outside.json"
    outside.write_text("{}")
    assert cli._serve_refusal(built) is None
    (built / "migration.json").unlink()
    (built / "migration.json").symlink_to(outside)
    reason = cli._serve_refusal(built)
    assert reason is not None and "migration.json is a symbolic link or not a regular file" in reason
    capsys.readouterr()
    assert cli.main(["dashboard", "--serve", str(built), "--no-open", "--port", "0"]) == 2
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and err.startswith("error: ") and "migration.json" in err
    (built / "migration.json").unlink()
    (built / "attestation.json").mkdir()                    # a listed name that is a directory
    assert "attestation.json is a symbolic link or not a regular file" in cli._serve_refusal(built)
    (built / "attestation.json").rmdir()
    assert cli._serve_refusal(built) is None                # an absent data file is not an error


def test_the_page_has_the_list_of_builds_of_the_tool():
    """web/signer-builds.js is generated from data/signer-builds.json (scripts/gen-web-sample.py): the page
    and the tool accept the same builds. It is a runtime file, so --serve checks its bytes."""
    web = Path(cli.__file__).resolve().parent / "web"
    text = (web / "signer-builds.js").read_text()
    marker = "export const SIGNER_BUILDS = "
    data = json.loads(text[text.index(marker) + len(marker):].rstrip().rstrip(";"))
    assert data == json.loads((web.parent / "data" / "signer-builds.json").read_text())
    assert "signer-builds.js" in cli.WEB_RUNTIME


def test_serve_refuses_a_changed_list_of_builds(built, tmp_path, capsys, monkeypatch):
    """A served folder cannot bring its own list of accepted builds."""
    monkeypatch.setattr(cli, "_load_for", lambda _a: pytest.fail("--serve needs no rule pack"))
    js = built / "signer-builds.js"
    js.write_text(js.read_text().replace("v1.26.0-cd900eea", "v9.9.9-00000000"))
    capsys.readouterr()
    assert cli.main(["dashboard", "--serve", str(built), "--no-open", "--port", "0"]) == 2
    assert "signer-builds.js is not the file of this asclepius" in capsys.readouterr().err
