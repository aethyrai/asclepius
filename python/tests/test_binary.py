"""Air-gapped single-file binary bootstrap (asclepius/_bootstrap.py).

The binary runs from a zipapp where the bundled data lives *inside* the zip and
`Path(__file__)/data` is not a real path. The bootstrap extracts that data into a
fresh, private, per-process dir so the (unchanged) filesystem pack resolution
keeps working. A regression here would make the binary silently find zero packs —
a false-clean — so these tests assert extraction works, is private + symlink-safe,
is bounded, fails closed, and that pack-less commands don't trigger it.
"""

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from asclepius import _bootstrap, cli, packs


@pytest.fixture(autouse=True)
def _reset():
    yield
    d = _bootstrap._extracted_data_dir
    _bootstrap._extracted_data_dir = None
    packs.set_bundled_data_dir(None)
    if d is not None:  # clean the per-process temp dir the test created
        import shutil

        shutil.rmtree(d.parent, ignore_errors=True)


def _mode(p: Path) -> int:
    return stat.S_IMODE(os.stat(p).st_mode)


# --- name allow-list -------------------------------------------------------
def test_safe_name_allowlist():
    assert _bootstrap._safe_name("pq-readiness.yaml")
    assert _bootstrap._safe_name("pack.schema.json")
    for bad in ("", ".", "..", "evil.py", "a/b.yaml", "..\\x.yaml", "x\x00.yaml", "run.sh.exe", "foo.pack.sh",
                "asc.sh"):
        assert not _bootstrap._safe_name(bad)


# --- extraction ------------------------------------------------------------
def test_extract_materialises_packs_and_schema():
    d = _bootstrap.extract_bundled_data()
    assert (d / "packs" / "pq-readiness.yaml").is_file()
    assert (d / "pack.schema.json").is_file()
    packs.set_bundled_data_dir(d)
    ids = {packs.load_pack(f).id for f in packs.list_builtin_packs()}
    assert "pq-readiness" in ids
    # the extracted schema is resolvable through the override (used by `validate`)
    assert packs.find_schema_path() == d / "pack.schema.json"


def test_extract_only_allowlisted_files():
    d = _bootstrap.extract_bundled_data()
    for f in d.rglob("*"):
        if f.is_file():
            assert _bootstrap._safe_name(f.name), f  # packs and schema only


def test_extract_is_memoised():
    assert _bootstrap.extract_bundled_data() is _bootstrap.extract_bundled_data()


def test_extracted_dir_and_files_are_private_and_nonexec():
    d = _bootstrap.extract_bundled_data()
    assert _mode(d) & 0o077 == 0                  # dir not group/other-accessible
    for f in d.rglob("*"):
        m = _mode(f)
        assert m & 0o077 == 0, f                  # no group/other access
        if f.is_file():
            assert m & 0o111 == 0, f              # never executable


def test_write_file_nofollow_refuses_symlink(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("original")
    link = tmp_path / "link"
    link.symlink_to(victim)
    with pytest.raises(OSError):
        _bootstrap._write_file_nofollow(link, b"pwned")
    assert victim.read_text() == "original"       # symlink was NOT followed


# --- bounds (tampered-archive guards) --------------------------------------
def test_extract_rejects_too_many_files(monkeypatch):
    monkeypatch.setattr(_bootstrap, "_MAX_DATA_FILES", 1)
    with pytest.raises(RuntimeError, match="too many files"):
        _bootstrap.extract_bundled_data()


def test_extract_rejects_oversized_file(monkeypatch):
    monkeypatch.setattr(_bootstrap, "_MAX_DATA_FILE_BYTES", 4)
    with pytest.raises(RuntimeError, match="too large"):
        _bootstrap.extract_bundled_data()


def test_extract_rejects_total_byte_budget(monkeypatch):
    monkeypatch.setattr(_bootstrap, "_MAX_TOTAL_BYTES", 4)
    with pytest.raises(RuntimeError, match="total size budget"):
        _bootstrap.extract_bundled_data()


def test_extract_fails_closed_when_no_packs(monkeypatch):
    # If extraction lands zero packs, raise rather than scan with no indicators.
    monkeypatch.setattr(_bootstrap, "_copy_tree", lambda *a, **k: None)
    with pytest.raises(RuntimeError, match="no packs"):
        _bootstrap.extract_bundled_data()


# --- ensure_bundled_data ----------------------------------------------------
def test_ensure_noop_on_real_install():
    assert _bootstrap._running_from_real_dir() is True
    _bootstrap.ensure_bundled_data()
    assert packs._BUNDLED_DATA_OVERRIDE is None


def test_ensure_zip_path_extracts_and_points_resolution(monkeypatch):
    monkeypatch.setattr(_bootstrap, "_running_from_real_dir", lambda: False)
    _bootstrap.ensure_bundled_data()
    assert packs._BUNDLED_DATA_OVERRIDE is not None
    ids = {packs.load_pack(f).id for f in packs.list_builtin_packs()}
    assert "pq-readiness" in ids


def test_ensure_fails_closed_when_no_writable_dir(monkeypatch):
    monkeypatch.setattr(_bootstrap, "_running_from_real_dir", lambda: False)

    def boom():
        raise OSError("read-only filesystem")

    monkeypatch.setattr(_bootstrap, "extract_bundled_data", boom)
    with pytest.raises(RuntimeError, match="writable temp dir"):
        _bootstrap.ensure_bundled_data()
    assert packs._BUNDLED_DATA_OVERRIDE is None


# --- CLI wiring -------------------------------------------------------------
def test_version_and_help_skip_extraction(monkeypatch):
    # --version/--help exit during arg parsing and must NOT trigger extraction
    # (so the binary works on a read-only host).
    called = []
    monkeypatch.setattr(_bootstrap, "ensure_bundled_data", lambda: called.append(1))
    for flag in ("--version", "--help"):
        with pytest.raises(SystemExit) as exc:
            cli.main([flag])
        assert exc.value.code == 0
    assert called == []


def test_list_packs_empty_exits_nonzero(monkeypatch):
    # "no indicators available" is a setup failure, not a clean result.
    monkeypatch.setattr(packs, "list_builtin_packs", lambda: [])
    assert cli.main(["list-packs"]) == 2


# --- end-to-end (opt-in: builds a real .pyz; needs PyYAML + dilithium-py/network) ----------
@pytest.mark.skipif(os.environ.get("ASCLEPIUS_E2E") != "1", reason="opt-in: builds a real .pyz binary")
def test_pyz_end_to_end_is_portable_and_finds_packs(tmp_path):
    import zipfile

    repo = Path(__file__).resolve().parents[2]
    subprocess.run(["sh", str(repo / "scripts" / "build-binary.sh")], cwd=repo, check=True, capture_output=True)
    pyz = repo / "dist" / "asclepius.pyz"
    assert pyz.is_file()
    # portability: no platform/ABI-specific extension modules baked in
    bad = [n for n in zipfile.ZipFile(pyz).namelist() if n.endswith((".so", ".pyd", ".dylib"))]
    assert not bad, bad
    home = tmp_path / "home"
    home.mkdir()
    env = {**os.environ, "HOME": str(home), "XDG_CACHE_HOME": str(tmp_path / "cache")}
    r = subprocess.run(
        [sys.executable, "-S", "-E", str(pyz), "list-packs"],
        capture_output=True, text=True, env=env,
    )
    assert r.returncode == 0 and "pq-readiness" in r.stdout

    # License notices survive the dist-info strip: ours + every bundled third-party dep (MIT).
    names = set(zipfile.ZipFile(pyz).namelist())
    for lic in ("licenses/asclepius-LICENSE", "licenses/pyyaml-LICENSE", "licenses/dilithium_py-LICENSE"):
        assert lic in names, lic
    # ML-DSA verifier is bundled, so signature checks work on a host without dilithium-py.
    # `-S -E` keeps the host's site-packages off sys.path: the verifier must come from the archive.
    assert "dilithium_py/ml_dsa/__init__.py" in names

    def run(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-S", "-E", str(pyz), *args], capture_output=True, text=True, env=env, cwd=tmp_path,
        )

    scan_root = tmp_path / "root"
    scan_root.mkdir()
    r = run("pq-scan", str(scan_root))
    assert r.returncode == 0, r.stdout + r.stderr
    # No key ships: a signature demand on the bundled (unsigned) pack fails closed.
    r = run("pq-scan", str(scan_root), "--require-signature")
    assert r.returncode == 2 and "no trust key" in r.stderr

    # A custom pack signed by the user's own key passes from the archive alone...
    src = repo / "python" / "src" / "asclepius" / "data" / "packs"
    custom = tmp_path / "custom.yaml"
    custom.write_text((src / "pq-readiness.yaml").read_text())
    assert run("keygen", "--secret-out", "k.sec", "--public-out", "k.pub").returncode == 0
    assert run("sign", str(custom), "--secret", "k.sec").returncode == 0
    gate = ("pq-scan", str(scan_root), "--pack", str(custom), "--require-signature", "--key", "k.pub")
    r = run(*gate)
    assert r.returncode == 0, r.stdout + r.stderr

    # ...and still fails closed on a tampered pack.
    custom.write_text(custom.read_text() + "\n# tampered\n")
    r = run(*gate)
    assert r.returncode == 2 and "INVALID" in r.stderr


def test_binary_constraints_match_the_lockfile():
    # the .pyz bundles exactly the locked PyYAML / dilithium-py (reproducible air-gapped binary)
    root = Path(__file__).resolve().parents[2]
    pins = {}
    for line in (root / "scripts" / "binary-constraints.txt").read_text().splitlines():
        if line and not line.startswith("#"):
            name, _, ver = line.partition("==")
            pins[name.lower()] = ver
    locked, name = {}, None
    for line in (root / "python" / "uv.lock").read_text().splitlines():
        if line.startswith("name = "):
            name = line.split('"')[1]
        elif line.startswith("version = ") and name in pins:
            locked[name] = line.split('"')[1]
    assert pins == locked and set(pins) == {"pyyaml", "dilithium-py"}
