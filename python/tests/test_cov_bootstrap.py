"""Coverage + hardening for the air-gapped .pyz bootstrap (asclepius/_bootstrap.py).

Complements tests/test_binary.py: exercises the extraction against a REAL zip archive (the
shape the .pyz actually has), the allow-list (no shell script is ever extracted), directory-name
guards, cleanup, and that no signature or key is ever extracted (the bundled pack ships unsigned).
"""

from __future__ import annotations

import os
import stat
import zipfile
from pathlib import Path

import pytest

from asclepius import _bootstrap, cli, packs, signing

DATA = Path(_bootstrap.__file__).resolve().parent / "data"


@pytest.fixture(autouse=True)
def _reset():
    yield
    d = _bootstrap._extracted_data_dir
    _bootstrap._extracted_data_dir = None
    packs.set_bundled_data_dir(None)
    if d is not None:
        _bootstrap._cleanup(d.parent)


def _mode(p: Path) -> int:
    return stat.S_IMODE(os.stat(p).st_mode)


def _budget() -> dict[str, int]:
    return {"files": _bootstrap._MAX_DATA_FILES, "bytes": _bootstrap._MAX_TOTAL_BYTES}


def _zip_of_data(tmp_path: Path) -> zipfile.Path:
    """Build a zip laid out like the .pyz (asclepius/data/...) and return its data Traversable."""
    zpath = tmp_path / "asclepius.pyz"
    with zipfile.ZipFile(zpath, "w") as zf:
        for f in sorted(DATA.rglob("*")):
            if f.is_file():
                zf.write(f, "asclepius/data/" + f.relative_to(DATA).as_posix())
    return zipfile.Path(str(zpath), "asclepius/data/")


# --- the allow-list -----------------------------------------------------------
@pytest.mark.parametrize("name", ["pq-readiness.yaml", "x.yml", "pack.schema.json"])
def test_safe_name_accepts_allowlisted(name):
    assert _bootstrap._safe_name(name)


@pytest.mark.parametrize("name", [
    "asc.sh", "p.pack.sh", "x/asc.sh", "../asc.sh", "..\\asc.sh", "asc.sh.py", "asc.sh\x00", "evil-asc.sh",
    "ASC.SH", "asc.sh/", "/asc.sh", "run.sh", "evil.py", "evil.pyc", "lib.so",
])
def test_safe_name_rejects_traversal_and_lookalikes(name):
    assert not _bootstrap._safe_name(name)


# --- real zip archive (the actual .pyz shape) ----------------------------------
def test_copy_tree_from_real_zip(tmp_path):
    dest = tmp_path / "out"
    os.mkdir(dest, 0o700)
    _bootstrap._copy_tree(_zip_of_data(tmp_path), dest, _budget())
    assert (dest / "packs" / "pq-readiness.yaml").is_file()
    assert (dest / "pack.schema.json").is_file()
    for f in dest.rglob("*"):
        assert _mode(f) & 0o077 == 0, f
        if f.is_file():
            assert _mode(f) & 0o111 == 0, f
            assert _bootstrap._safe_name(f.name), f


def test_zip_with_hostile_entries_only_lands_allowlisted(tmp_path):
    zpath = tmp_path / "evil.pyz"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("asclepius/data/packs/ok.yaml", "id: ok\nname: OK\n")
        zf.writestr("asclepius/data/packs/evil.py", "import os\n")
        zf.writestr("asclepius/data/asc.sh.py", "x")
        zf.writestr("asclepius/data/asc.sh", "#!/bin/sh\n")
    dest = tmp_path / "out"
    os.mkdir(dest, 0o700)
    _bootstrap._copy_tree(zipfile.Path(str(zpath), "asclepius/data/"), dest, _budget())
    landed = sorted(p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file())
    assert landed == ["packs/ok.yaml"]   # no shell script and no Python lands


# --- directory-name guard (line 89) ------------------------------------------
class _FakeEntry:
    def __init__(self, name: str, *, children=None, data: bytes = b""):
        self.name = name
        self._children = children
        self._data = data

    def is_dir(self) -> bool:
        return self._children is not None

    def iterdir(self):
        return iter(self._children or [])

    def read_bytes(self) -> bytes:
        return self._data


@pytest.mark.parametrize("bad", ["..", ".", "a/b", "a\\b", "x\x00y"])
def test_copy_tree_skips_unsafe_directory_names(tmp_path, bad):
    inner = _FakeEntry("pwn.yaml", data=b"id: x\n")
    root = _FakeEntry("data", children=[
        _FakeEntry(bad, children=[inner]),
        _FakeEntry("packs", children=[_FakeEntry("ok.yaml", data=b"id: ok\n")]),
    ])
    dest = tmp_path / "out"
    os.mkdir(dest, 0o700)
    _bootstrap._copy_tree(root, dest, _budget())
    assert (dest / "packs" / "ok.yaml").read_bytes() == b"id: ok\n"
    # nothing escaped dest, and the unsafe dir was not materialised
    assert not (tmp_path / "pwn.yaml").exists()
    assert [p.name for p in dest.iterdir()] == ["packs"]


def test_copy_tree_refuses_to_clobber_existing_file(tmp_path):
    dest = tmp_path / "out"
    os.mkdir(dest, 0o700)
    (dest / "a.yaml").write_text("original")
    with pytest.raises(FileExistsError):
        _bootstrap._copy_tree(_FakeEntry("d", children=[_FakeEntry("a.yaml", data=b"x")]), dest, _budget())
    assert (dest / "a.yaml").read_text() == "original"


# --- cleanup (lines 127-130) ---------------------------------------------------
def test_cleanup_removes_tree_and_tolerates_missing(tmp_path):
    victim = tmp_path / "asclepius-x"
    (victim / "data" / "packs").mkdir(parents=True)
    (victim / "data" / "packs" / "p.yaml").write_text("x")
    _bootstrap._cleanup(victim)
    assert not victim.exists()
    _bootstrap._cleanup(victim)          # already gone: must not raise (atexit safety)


def test_extract_registers_cleanup_of_private_parent(monkeypatch):
    registered = []
    monkeypatch.setattr(_bootstrap.atexit, "register", lambda fn, *a: registered.append((fn, a)))
    d = _bootstrap.extract_bundled_data()
    assert registered == [(_bootstrap._cleanup, (d.parent,))]
    assert d.parent.name.startswith("asclepius-")
    assert _mode(d.parent) == 0o700


# --- no signature material ships or extracts ---------------------------------
def test_extract_carries_no_signature_and_no_trust_key():
    """The bundled pack ships unsigned and no trust key ships. A tampered archive cannot make the
    extraction write a `.sig` or a `.pub` either: both are off the allow-list."""
    d = _bootstrap.extract_bundled_data()
    assert not (d / "trust").exists()
    assert not list(d.rglob("*.sig")) and not list(d.rglob("*.pub"))
    for bad in ("x.yaml.sig", "asclepius.pub", "../asclepius.pub", "x.sig.py"):
        assert not _bootstrap._safe_name(bad)


@pytest.mark.skipif(not signing._backend_available(), reason="ML-DSA backend not installed")
def test_signature_status_fails_closed_from_extracted_binary_data(monkeypatch, tmp_path):
    monkeypatch.delenv("ASCLEPIUS_TRUST_KEY", raising=False)
    monkeypatch.delenv("ASCLEPIUS_PACKS_DIR", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))       # no user-installed packs shadowing bundled ones
    monkeypatch.chdir(tmp_path)                     # no ./packs shadowing either
    monkeypatch.setattr(_bootstrap, "_running_from_real_dir", lambda: False)
    _bootstrap.ensure_bundled_data()
    assert packs._BUNDLED_DATA_OVERRIDE is not None
    pack = packs.resolve_pack("pq-readiness")
    assert packs._BUNDLED_DATA_OVERRIDE in pack.parents   # resolved from the extracted dir
    ok, why = cli._signature_status(pack, None)
    assert ok is False and "no trust key" in why


# --- dashboard assets from the .pyz (asc dashboard used to fail: web/ lived inside the zip) -----


@pytest.fixture
def _web_reset():
    _bootstrap._extracted_web_dir = None
    yield
    d = _bootstrap._extracted_web_dir
    _bootstrap._extracted_web_dir = None
    if d is not None:
        _bootstrap._cleanup(d.parent)


def _zip_root(tmp_path: Path, entries: dict[str, bytes]) -> zipfile.Path:
    zpath = tmp_path / "a.pyz"
    with zipfile.ZipFile(zpath, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return zipfile.Path(str(zpath), "")


def test_extract_web_assets_from_zip_allowlist_and_modes(tmp_path, monkeypatch, _web_reset):
    root = _zip_root(tmp_path, {
        "asclepius/web/index.html": b"<html>", "asclepius/web/app.js": b"x", "asclepius/web/s.json": b"{}",
        "asclepius/web/README.md": b"doc", "asclepius/web/evil.py": b"import os", "asclepius/web/x.sh": b"rm",
    })
    monkeypatch.setattr(_bootstrap, "files", lambda _pkg: root / "asclepius")
    web = _bootstrap.extract_web_assets()
    assert sorted(p.name for p in web.iterdir()) == ["app.js", "index.html", "s.json"]
    assert all(_mode(p) == 0o600 for p in web.iterdir())
    assert _mode(web) == 0o700 and _mode(web.parent) == 0o700
    assert _bootstrap.extract_web_assets() is web  # memoised


def test_extract_web_assets_fails_closed_without_index(tmp_path, monkeypatch, _web_reset):
    root = _zip_root(tmp_path, {"asclepius/web/app.js": b"x"})
    monkeypatch.setattr(_bootstrap, "files", lambda _pkg: root / "asclepius")
    with pytest.raises(RuntimeError, match="dashboard assets"):
        _bootstrap.extract_web_assets()
    assert _bootstrap._extracted_web_dir is None


def test_web_suffixes_do_not_widen_the_data_allowlist():
    assert not _bootstrap._safe_name("index.html") and not _bootstrap._safe_name("app.js")
    assert not _bootstrap._safe_name("asc.sh", _bootstrap._WEB_SUFFIXES)  # never a shell script
    assert _bootstrap._safe_name("app.js", _bootstrap._WEB_SUFFIXES)


def test_cli_web_assets_dir_uses_package_dir_when_real():
    assert cli._web_assets_dir() == Path(cli.__file__).resolve().parent / "web"


def test_cli_web_assets_dir_extracts_when_inside_zip(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "__file__", str(tmp_path / "asclepius.pyz" / "asclepius" / "cli.py"))
    extracted = tmp_path / "extracted-web"
    monkeypatch.setattr(_bootstrap, "extract_web_assets", lambda: extracted)
    assert cli._web_assets_dir() == extracted


def test_cli_web_assets_dir_falls_back_so_caller_reports_missing(tmp_path, monkeypatch):
    fake = tmp_path / "asclepius.pyz" / "asclepius" / "cli.py"
    monkeypatch.setattr(cli, "__file__", str(fake))

    def boom():
        raise RuntimeError("corrupt")

    monkeypatch.setattr(_bootstrap, "extract_web_assets", boom)
    assert cli._web_assets_dir() == fake.parent / "web"
    with pytest.raises(packs.PackError, match="dashboard assets not found"):
        cli._build_web_pack(tmp_path / "out", scan_path=None, pack=None, secret=None, public=None, framework=None)
