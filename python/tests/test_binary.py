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


# --- end-to-end (opt-in: builds a real .pyz; needs PyYAML or the network) ----------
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
    for lic in ("licenses/asclepius-LICENSE", "licenses/pyyaml-LICENSE"):
        assert lic in names, lic
    # The archive holds no ML-DSA code. The commands that sign and verify call the signer program.
    assert not [n for n in names if "dilithium" in n.lower()]
    assert "asclepius/data/signer-builds.json" in names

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

    # The binary with no signer program beside it: a scan works, and each command that signs or
    # verifies refuses with one line and exit 2.
    r = run("keygen", "--secret-out", "k.sec", "--public-out", "k.pub")
    assert r.returncode == 2 and "no signer program" in r.stderr and "Traceback" not in r.stderr
    assert not (tmp_path / "k.sec").exists()


@pytest.fixture(scope="module")
def pyz_pair(tmp_path_factory):
    """asclepius.pyz built with the digest of the signer program of this machine, and that program.
    The program is the one in python/src/asclepius/_bin (scripts/build-signer.sh writes it)."""
    import shutil

    from asclepius import signing

    repo = Path(__file__).resolve().parents[2]
    program = repo / "python" / "src" / "asclepius" / "_bin" / "asclepius-signer"
    if not program.is_file():
        pytest.fail("ASCLEPIUS_E2E=1 needs a signer program in python/src/asclepius/_bin")
    name = "asclepius-signer-" + signing.host_platform().replace("/", "-")
    signers = tmp_path_factory.mktemp("signers")
    shutil.copy(program, signers / name)
    env = {**os.environ, "ASC_SIGNERS": str(signers)}
    built = subprocess.run(["sh", str(repo / "scripts" / "build-binary.sh")], cwd=repo, capture_output=True,
                           text=True, env=env)
    assert built.returncode == 0, built.stderr
    out = tmp_path_factory.mktemp("pair")
    shutil.copy(repo / "dist" / "asclepius.pyz", out / "asclepius.pyz")
    shutil.copy(program, out / name)
    (out / name).chmod(0o755)
    return out, name


def _pyz(directory: Path, *args: str, cwd: Path) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    return subprocess.run([sys.executable, "-S", "-E", str(directory / "asclepius.pyz"), *args], capture_output=True,
                          text=True, cwd=cwd, env=env)


def _sign_and_verify(directory: Path, work: Path, real_signer: dict) -> None:
    tree = work / "tree"
    tree.mkdir()
    (tree / "a.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n"
                               "rsa.generate_private_key(65537, 2048)\n")
    keygen = _pyz(directory, "keygen", "--secret-out", "k.sec", "--public-out", "k.pub", cwd=work)
    assert keygen.returncode == 0, keygen.stderr
    attest = _pyz(directory, "attest", str(tree), "--secret", "k.sec", "-o", "att.json", cwd=work)
    assert attest.returncode == 0, attest.stderr
    verify = _pyz(directory, "verify", "att.json", "--key", "k.pub", cwd=work)
    if real_signer["release"]:
        assert verify.returncode == 0 and "CMVP #5581" in verify.stdout, verify.stdout + verify.stderr
    else:                       # a development program: the statement is refused, and the signature holds
        assert verify.returncode in (0, 1) and "signature: valid" in verify.stdout, verify.stdout + verify.stderr


E2E = pytest.mark.skipif(os.environ.get("ASCLEPIUS_E2E") != "1", reason="opt-in: builds a real .pyz binary")


@E2E
def test_the_pyz_finds_the_program_beside_it_and_signs(pyz_pair, real_signer, tmp_path):
    directory, _name = pyz_pair
    _sign_and_verify(directory, tmp_path, real_signer)


@E2E
def test_the_pyz_pair_in_a_world_writable_directory(pyz_pair, real_signer, tmp_path):
    """A directory of mode 1777, as /tmp: the pair signs. A program that another user put there in
    place of the real one is refused by the digest inside the archive."""
    import shutil

    directory, name = pyz_pair
    shared = tmp_path / "shared"
    shared.mkdir()
    shutil.copy(directory / "asclepius.pyz", shared / "asclepius.pyz")
    shutil.copy(directory / name, shared / name)
    shared.chmod(0o1777)
    work = tmp_path / "work"
    work.mkdir()
    _sign_and_verify(shared, work, real_signer)
    (shared / name).write_bytes((shared / name).read_bytes() + b"\0")         # a swapped file
    refused = _pyz(shared, "keygen", "--secret-out", "k2.sec", "--public-out", "k2.pub", cwd=work)
    assert refused.returncode == 2 and "not the file that this install shipped" in refused.stderr
    assert not (work / "k2.sec").exists()


@E2E
def test_the_pyz_has_no_program_inside_and_names_the_digest(pyz_pair):
    import hashlib
    import zipfile

    directory, name = pyz_pair
    archive = zipfile.ZipFile(directory / "asclepius.pyz")
    assert "asclepius/_bin/asclepius-signer" not in archive.namelist()
    assert not [n for n in archive.namelist() if "dilithium" in n.lower()]
    digest = hashlib.sha256((directory / name).read_bytes()).hexdigest()
    assert archive.read("asclepius/_bin/SIGNER.sha256").decode() == f"{digest}  {name}\n"


def test_binary_constraints_match_the_lockfile():
    # the .pyz bundles exactly the locked PyYAML (reproducible air-gapped binary)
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
    assert pins == locked and set(pins) == {"pyyaml"}      # no ML-DSA code in the archive
