"""A wheel for each platform holds the signer program. No published wheel is `py3-none-any`.

The first part RUNS the scripts with small stand-ins and needs no Go. The second part (ASCLEPIUS_E2E=1)
builds the real wheel with the pinned Go and installs it with pip and with uv, under two umasks.
"""
import base64
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

import asclepius

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
RETAG = SCRIPTS / "retag-wheel.py"
TAGS = {
    "linux-x86_64": "manylinux2014_x86_64.musllinux_1_1_x86_64",
    "linux-aarch64": "manylinux2014_aarch64.musllinux_1_1_aarch64",
    "darwin-arm64": "macosx_13_0_arm64",
}
PROGRAM = "asclepius/_bin/asclepius-signer"
DIGEST = "asclepius/_bin/SIGNER.sha256"


def _record_line(name: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return f"{name},sha256={digest},{len(data)}"


def _wheel(tmp_path: Path, *, program: "bytes | None" = b"#!/bin/sh\necho signer\n", mode: int = 0o755,
           digest: "str | None" = None, tag: str = "py3-none-any") -> Path:
    """A small wheel in the form that `uv build --wheel` writes for this project."""
    dist = "asclepius_scan-0.2.0.dist-info"
    files: list[tuple[str, bytes, int]] = [("asclepius/__init__.py", b'__version__ = "0.2.0"\n', 0o644)]
    if program is not None:
        files.append((PROGRAM, program, mode))
        files.append((DIGEST, f"{digest or hashlib.sha256(program).hexdigest()}  asclepius-signer\n".encode(), 0o644))
    files.append((f"{dist}/METADATA", b"Metadata-Version: 2.4\nName: asclepius-scan\nVersion: 0.2.0\n", 0o644))
    files.append((f"{dist}/WHEEL", f"Wheel-Version: 1.0\nGenerator: setuptools\nRoot-Is-Purelib: true\n"
                                   f"Tag: {tag}\n\n".encode(), 0o644))
    record = "\n".join(_record_line(n, d) for n, d, _ in files) + f"\n{dist}/RECORD,,\n"
    files.append((f"{dist}/RECORD", record.encode(), 0o644))
    path = tmp_path / "in" / f"asclepius_scan-0.2.0-{tag}.whl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data, file_mode in files:
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 8, 0, 0, 0))
            info.external_attr = (stat.S_IFREG | file_mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return path


def _retag(wheel: Path, tag: str, out: Path):
    return subprocess.run([sys.executable, "-I", str(RETAG), str(wheel), tag, str(out)], capture_output=True,
                          text=True)


def _refused(result, *texts: str) -> None:
    assert result.returncode == 1, (result.returncode, result.stdout, result.stderr)
    lines = result.stderr.strip().splitlines()
    assert len(lines) == 1 and lines[0].startswith("retag-wheel: "), result.stderr
    for text in texts:
        assert text in lines[0], (text, lines[0])


# --- the retag script ----------------------------------------------------------------------------------
@pytest.mark.parametrize("tag", sorted(TAGS.values()))
def test_retag_makes_a_platform_wheel(tag, tmp_path):
    source = _wheel(tmp_path)
    out = tmp_path / "out"
    result = _retag(source, tag, out)
    assert result.returncode == 0, result.stderr
    (made,) = out.iterdir()
    assert made.name == f"asclepius_scan-0.2.0-py3-none-{tag}.whl" and result.stdout.strip() == str(made)
    old, new = zipfile.ZipFile(source), zipfile.ZipFile(made)
    assert [i.filename for i in old.infolist()] == [i.filename for i in new.infolist()]
    wheel_file = "asclepius_scan-0.2.0.dist-info/WHEEL"
    lines = new.read(wheel_file).decode().splitlines()
    assert "Root-Is-Purelib: false" in lines and "Root-Is-Purelib: true" not in lines
    assert [ln for ln in lines if ln.startswith("Tag: ")] == [f"Tag: py3-none-{t}" for t in tag.split(".")]
    for info in old.infolist():
        if info.filename not in (wheel_file, "asclepius_scan-0.2.0.dist-info/RECORD"):
            assert new.read(info.filename) == old.read(info.filename), info.filename
        assert new.getinfo(info.filename).external_attr == info.external_attr, info.filename
    assert (new.getinfo(PROGRAM).external_attr >> 16) & 0o777 == 0o755
    # each line of RECORD is true for the new archive
    for line in new.read("asclepius_scan-0.2.0.dist-info/RECORD").decode().splitlines():
        name, hashed, size = line.rsplit(",", 2)
        if hashed:
            assert line == _record_line(name, new.read(name)), name


def test_retag_refuses_a_wheel_that_cannot_sign(tmp_path):
    tag = TAGS["linux-x86_64"]
    _refused(_retag(_wheel(tmp_path / "a", program=None), tag, tmp_path / "o1"), "no signer program")
    _refused(_retag(_wheel(tmp_path / "b", mode=0o644), tag, tmp_path / "o2"), "execute")
    _refused(_retag(_wheel(tmp_path / "c", digest="0" * 64), tag, tmp_path / "o3"), "digest")
    _refused(_retag(_wheel(tmp_path / "d", program=b""), tag, tmp_path / "o4"), "empty")
    for out in ("o1", "o2", "o3", "o4"):
        assert not (tmp_path / out).exists() or list((tmp_path / out).iterdir()) == [], out


def test_retag_refuses_another_input_or_tag(tmp_path):
    _refused(_retag(_wheel(tmp_path / "a", tag="py3-none-manylinux2014_x86_64"), TAGS["darwin-arm64"],
                    tmp_path / "o1"), "py3-none-any")
    for tag in ("any", "win_amd64", "macosx_11_0_x86_64", "manylinux2014_x86_64.win_amd64", ""):
        _refused(_retag(_wheel(tmp_path / f"b{tag}"), tag, tmp_path / "o2"), "platform tag")
    out = tmp_path / "o3"
    out.mkdir()
    existing = out / f"asclepius_scan-0.2.0-py3-none-{TAGS['linux-x86_64']}.whl"
    existing.write_bytes(b"old")
    _refused(_retag(_wheel(tmp_path / "c"), TAGS["linux-x86_64"], out), "exists")
    assert existing.read_bytes() == b"old"


# --- the build script ----------------------------------------------------------------------------------
def _fake_uname(tmp_path: Path, system: str, machine: str) -> dict:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "uname").write_text(f'#!/bin/sh\ncase "$1" in -s) echo {system} ;; -m) echo {machine} ;; esac\n')
    (bin_dir / "uname").chmod(0o755)
    return {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}


@pytest.mark.parametrize("system, machine", [("Linux", "riscv64"), ("Darwin", "x86_64"), ("MINGW64_NT-10.0", "x86_64"),
                                             ("FreeBSD", "amd64")])
def test_build_wheel_refuses_a_platform_with_no_signer(system, machine, tmp_path):
    result = subprocess.run(["sh", str(SCRIPTS / "build-wheel.sh"), str(tmp_path / "dist")], capture_output=True,
                            text=True, env=_fake_uname(tmp_path, system, machine))
    assert result.returncode == 1 and result.stderr.startswith("build-wheel: ")
    assert f"{system}/{machine}" in result.stderr and not (tmp_path / "dist").exists()


def test_build_wheel_usage_errors_are_exit_2(tmp_path):
    for args in ([], ["a", "b"], ["--dev"], ["--release", "a"]):
        result = subprocess.run(["sh", str(SCRIPTS / "build-wheel.sh"), *args], capture_output=True, text=True)
        assert result.returncode == 2 and "usage" in result.stderr, args


# --- what goes into which archive ----------------------------------------------------------------------
@pytest.mark.skipif(sys.version_info < (3, 11), reason="tomllib needs Python 3.11")
def test_the_program_is_package_data_and_the_source_archive_has_the_go_source():
    import tomllib

    for name in ("python/pyproject.toml", "pyproject.toml"):
        data = tomllib.loads((ROOT / name).read_text())["tool"]["setuptools"]["package-data"]["asclepius"]
        assert "_bin/asclepius-signer" in data and "_bin/SIGNER.sha256" in data, name
    manifest = (ROOT / "python" / "MANIFEST.in").read_text().splitlines()
    assert "prune src/asclepius/_bin" in manifest and "graft signer" in manifest
    link = ROOT / "python" / "signer"
    assert link.is_symlink() and os.readlink(link) == "../signer"


# --- the real wheel, with the pinned Go -------------------------------------------------------------------
E2E = pytest.mark.skipif(os.environ.get("ASCLEPIUS_E2E") != "1", reason="opt-in: builds and installs a real wheel")


def _host() -> str:
    machine = os.uname().machine.lower()
    return f"{sys.platform}-{'arm64' if machine in ('aarch64', 'arm64') and sys.platform == 'darwin' else machine}"


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    out = tmp_path_factory.mktemp("wheel")
    result = subprocess.run(["sh", str(SCRIPTS / "build-wheel.sh"), str(out)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    (wheel,) = out.glob("*.whl")
    sdist_dir = tmp_path_factory.mktemp("sdist")
    subprocess.run(["uv", "build", "--sdist", "--out-dir", str(sdist_dir), str(ROOT / "python")], check=True,
                   capture_output=True)
    (sdist,) = sdist_dir.glob("*.tar.gz")
    return wheel, sdist


@E2E
def test_wheel_tag_is_for_the_platform_not_any(built):
    wheel, _sdist = built
    version = asclepius.__version__   # the built package, not the synthetic wheels above
    assert wheel.name == f"asclepius_scan-{version}-py3-none-{TAGS[_host()]}.whl"
    assert "Root-Is-Purelib: false" in zipfile.ZipFile(wheel).read(f"asclepius_scan-{version}.dist-info/WHEEL").decode()


@E2E
def test_wheel_holds_the_release_program_and_its_digest(built):
    wheel, _sdist = built
    z = zipfile.ZipFile(wheel)
    program = z.read(PROGRAM)
    assert (z.getinfo(PROGRAM).external_attr >> 16) & 0o777 == 0o755
    assert z.read(DIGEST).decode() == f"{hashlib.sha256(program).hexdigest()}  asclepius-signer\n"
    assert program == (ROOT / "python" / "src" / PROGRAM.replace("asclepius/", "asclepius/", 1)).read_bytes()


def _venv(tmp_path: Path, installer: str, umask: int) -> Path:
    venv = tmp_path / f"venv-{installer}"
    if installer == "uv":
        subprocess.run(["uv", "venv", "--python", sys.executable, str(venv)], check=True, capture_output=True)
    else:
        subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True, capture_output=True)
    return venv


def _install(venv: Path, installer: str, target: Path, umask: int) -> None:
    if installer == "uv":
        command = f'uv pip install --python "{venv}/bin/python" "{target}"'
    else:
        command = f'"{venv}/bin/python" -m pip install --quiet "{target}"'
    subprocess.run(["sh", "-c", f"umask {umask:03o}; {command}"], check=True, capture_output=True)


def _clean_env() -> dict:
    return {k: v for k, v in os.environ.items() if k not in ("ASCLEPIUS_DEV_SIGNER", "PYTHONPATH")}


@E2E
@pytest.mark.parametrize("installer", ["pip", "uv"])
@pytest.mark.parametrize("umask", [0o002, 0o022])
def test_real_install_signs(built, installer, umask, tmp_path):
    """A normal install signs: with pip and with uv, and with the umask of Ubuntu and Debian (0002),
    which makes each file of the environment group-writable."""
    wheel, _sdist = built
    venv = _venv(tmp_path, installer, umask)
    _install(venv, installer, wheel, umask)
    asc = str(venv / "bin" / "asc")
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "a.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n"
                               "rsa.generate_private_key(65537, 2048)\n")
    env = _clean_env()
    run = lambda *a: subprocess.run([asc, *a], capture_output=True, text=True, cwd=tmp_path, env=env)  # noqa: E731
    keygen = run("keygen", "--secret-out", "k.sec", "--public-out", "k.pub")
    assert keygen.returncode == 0, keygen.stderr
    assert "CMVP #5581" in keygen.stderr                              # the release form, with no variable
    attest = run("attest", str(tree), "--secret", "k.sec", "--public", "k.pub", "-o", "att.json")
    assert attest.returncode == 0, attest.stderr
    verify = run("verify", "att.json", "--key", "k.pub", "--cbom", "att.cbom.json")
    assert verify.returncode == 0 and "CMVP #5581" in verify.stdout, verify.stdout + verify.stderr
    installed = next(venv.glob("lib/python*/site-packages/asclepius/_bin/asclepius-signer"))
    assert os.access(installed, os.X_OK)


@E2E
def test_the_source_archive_has_the_go_source_and_no_program(built):
    _wheel_path, sdist = built
    names = tarfile.open(sdist).getnames()
    assert not [n for n in names if "/_bin/" in n or n.endswith("/_bin")]
    assert any(n.endswith("/signer/go.mod") for n in names) and any(n.endswith("/signer/GO_VERSION") for n in names)


@E2E
def test_install_from_the_source_distribution_scans_and_refuses_to_sign(built, tmp_path):
    _wheel_path, sdist = built
    venv = _venv(tmp_path, "pip", 0o022)
    _install(venv, "pip", sdist, 0o022)
    asc = str(venv / "bin" / "asc")
    env = _clean_env()
    scan = subprocess.run([asc, "pq-scan", str(tmp_path)], capture_output=True, text=True, env=env)
    assert scan.returncode in (0, 1), scan.stderr
    keygen = subprocess.run([asc, "keygen", "--secret-out", str(tmp_path / "k.sec"), "--public-out",
                             str(tmp_path / "k.pub")], capture_output=True, text=True, env=env)
    assert keygen.returncode == 2 and "no signer program" in keygen.stderr and "Traceback" not in keygen.stderr
    assert not (tmp_path / "k.sec").exists()
    assert shutil.which("asc", path=str(venv / "bin")) == asc
