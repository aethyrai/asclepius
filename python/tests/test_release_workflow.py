"""The release: each platform builds and runs its own signer, and a gate checks each file of the release.

The tests RUN the gate script and the install script of the GitHub Action with small stand-ins, and
read the two workflow files as YAML.
"""
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
VERSION = "0.2.0"
PLATFORMS = {"linux-amd64": "manylinux2014_x86_64.musllinux_1_1_x86_64",
             "linux-arm64": "manylinux2014_aarch64.musllinux_1_1_aarch64",
             "darwin-arm64": "macosx_13_0_arm64"}
RELEASE_MODULE = {"name": "Go Cryptographic Module", "version": "v1.26.0", "build": "v1.26.0-cd900eea",
                  "certificate": "CMVP #5581", "fips140_enabled": True, "release": True,
                  "program": "asclepius-signer 0.2.0", "platform": "linux/amd64"}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _zip(path: Path, members: "dict[str, bytes]") -> None:
    with zipfile.ZipFile(path, "w") as z:
        for name, data in members.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFREG | (0o755 if name.endswith("asclepius-signer") else 0o644)) << 16
            z.writestr(info, data)


def _dist(tmp_path: Path, **changes) -> Path:
    """A release directory as the build job assembles it. `changes` breaks one part of it."""
    dist = tmp_path / "dist"
    dist.mkdir()
    sample = json.dumps({"schema_version": "3", "signer": {"algorithm": "ML-DSA-65",
                                                         "module": changes.get("sample", RELEASE_MODULE)}})
    programs = {}
    for platform, tag in PLATFORMS.items():
        program = changes.get(f"program-{platform}", f"program for {platform}".encode())
        programs[platform] = program
        if f"skip-program-{platform}" not in changes:
            (dist / f"asclepius-signer-{platform}").write_bytes(program)
        if f"skip-wheel-{platform}" in changes:
            continue
        inside = changes.get(f"wheel-program-{platform}", program)
        _zip(dist / f"asclepius_scan-{VERSION}-py3-none-{tag}.whl", {
            "asclepius/__init__.py": b"",
            "asclepius/_bin/asclepius-signer": inside,
            "asclepius/_bin/SIGNER.sha256": f"{_sha(inside)}  asclepius-signer\n".encode(),
            "asclepius/web/attestation.sample.json": sample.encode()})
    if "any-wheel" in changes:
        _zip(dist / f"asclepius_scan-{VERSION}-py3-none-any.whl", {"asclepius/__init__.py": b""})
    sdist_members = {f"asclepius_scan-{VERSION}/signer/go.mod": b"module x\n",
                     f"asclepius_scan-{VERSION}/src/asclepius/__init__.py": b""}
    if "sdist-program" in changes:
        sdist_members[f"asclepius_scan-{VERSION}/src/asclepius/_bin/asclepius-signer"] = b"x"
    with tarfile.open(dist / f"asclepius_scan-{VERSION}.tar.gz", "w:gz") as tar:
        for name, data in sdist_members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    lines = changes.get("pyz-digests",
                        "".join(f"{_sha(programs[p])}  asclepius-signer-{p}\n" for p in sorted(PLATFORMS)))
    pyz = {"__main__.py": b"", "asclepius/__init__.py": b"", "asclepius/_bin/SIGNER.sha256": lines.encode()}
    if "pyz-program" in changes:
        pyz["asclepius/_bin/asclepius-signer"] = b"x"
    _zip(dist / "asclepius.pyz", pyz)
    return dist


def _gate(dist: Path):
    return subprocess.run([sys.executable, "-I", str(SCRIPTS / "release-gate.py"), str(dist)], capture_output=True,
                          text=True)


def test_the_gate_passes_a_complete_release(tmp_path):
    result = _gate(_dist(tmp_path))
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().endswith("release-gate: ok")


BROKEN = {
    "a wheel for any platform": ({"any-wheel": 1}, "py3-none-any"),
    "no wheel for one platform": ({"skip-wheel-linux-arm64": 1}, "manylinux2014_aarch64"),
    "no program for one platform": ({"skip-program-darwin-arm64": 1}, "asclepius-signer-darwin-arm64"),
    "a wheel with another program": ({"wheel-program-linux-amd64": b"another"}, "linux-amd64"),
    "a program in the source archive": ({"sdist-program": 1}, "source archive"),
    "a program in the single file": ({"pyz-program": 1}, "asclepius.pyz"),
    "the single file names two programs": ({"pyz-digests": "x  asclepius-signer-linux-amd64\n"}, "asclepius.pyz"),
    "a development sample": ({"sample": {**RELEASE_MODULE, "release": False, "certificate": None}}, "sample"),
    "a sample with no certificate": ({"sample": {**RELEASE_MODULE, "certificate": None}}, "sample"),
}


@pytest.mark.parametrize("case", sorted(BROKEN))
def test_the_gate_refuses(case, tmp_path):
    changes, text = BROKEN[case]
    result = _gate(_dist(tmp_path, **changes))
    assert result.returncode == 1, result.stdout + result.stderr
    assert result.stderr.startswith("release-gate: ") and text in result.stderr, result.stderr


def test_the_gate_refuses_an_empty_or_absent_directory(tmp_path):
    assert _gate(tmp_path / "absent").returncode == 1
    (tmp_path / "empty").mkdir()
    assert _gate(tmp_path / "empty").returncode == 1


# --- the release workflow ---------------------------------------------------------------------------------
def _release() -> dict:
    return yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text())["jobs"]


def _runs(job: dict) -> str:
    return "\n".join(s.get("run", "") for s in job["steps"])


def test_release_job_gates():
    jobs = _release()
    signer = jobs["signer"]
    rows = {r["platform"]: r for r in signer["strategy"]["matrix"]["include"]}
    assert {p: r["runner"] for p, r in rows.items()} == {
        "linux/amd64": "ubuntu-24.04", "linux/arm64": "ubuntu-24.04-arm", "darwin/arm64": "macos-15"}
    assert signer["runs-on"] == "${{ matrix.runner }}" and signer["strategy"]["fail-fast"] is False
    text = json.dumps(jobs)
    assert "GOOS" not in text and "GOARCH" not in text and "qemu" not in text.lower()   # each platform natively
    assert "--dev" not in text and "ASCLEPIUS_DEV_SIGNER" not in text                    # no development build
    runs = _runs(signer)
    assert "scripts/install-go.sh" in runs and runs.count("sh scripts/build-signer.sh") == 2 and "cmp " in runs
    for fact in ('"release":true', '"certificate":"CMVP #5581"', '"module_build":"v1.26.0-cd900eea"',
                 '"ready":true', '"platform":"${{ matrix.platform }}"'):
        assert fact in runs, fact
    assert "scripts/check-signer.sh" in runs and "sh scripts/build-wheel.sh dist" in runs
    assert "tests/test_wheel.py" in runs                     # the wheel of each platform installs and signs
    build = jobs["build"]
    assert build["needs"] == "signer" and build["runs-on"] == "ubuntu-24.04"
    runs = _runs(build)
    assert "ASC_SIGNERS=dist" in runs and "scripts/release-gate.py dist" in runs
    assert "uv build --sdist" in runs and "python -m build" not in runs
    gate_step = next(s for s in build["steps"] if "release-gate.py" in s.get("run", ""))
    checksums = next(s for s in build["steps"] if "SHA256SUMS" in s.get("run", ""))
    assert build["steps"].index(gate_step) < build["steps"].index(checksums)
    tests = next(s for s in build["steps"] if s.get("name") == "Test suite with the release program")
    assert tests["env"] == {"ASCLEPIUS_REQUIRE_SIGNER": "1", "ASCLEPIUS_REQUIRE_NODE": "1"}
    smoke = next(s for s in build["steps"] if s.get("name") == "Smoke-test the single file with its signer")
    for command in ("keygen", "attest", "verify"):
        assert f"asclepius.pyz {command}" in smoke["run"], command
    assert "CMVP #5581" in smoke["run"]
    attest = next(s for s in build["steps"] if s.get("uses", "").startswith("actions/attest-build-provenance"))
    assert "dist/asclepius-signer-*" in attest["with"]["subject-path"]


def test_the_sample_statement_gate_is_in_the_release_job():
    assert "attestation.sample.json" in (SCRIPTS / "release-gate.py").read_text()
    assert "scripts/release-gate.py dist" in _runs(_release()["build"])


def test_pypi_gets_wheels_and_the_source_archive_only():
    publish = _runs(_release()["pypi"])
    assert "rm -f asclepius.pyz asclepius-signer-* SHA256SUMS" in publish


def test_the_image_holds_the_signer_and_signs_before_it_is_pushed():
    image = _release()["image"]
    runs = _runs(image)
    assert "asclepius-signer-linux-amd64" in runs and "python/src/asclepius/_bin/asclepius-signer" in runs
    names = [s.get("name", "") for s in image["steps"]]
    assert names.index("The image signs") < names.index("Push the image")
    signs = next(s for s in image["steps"] if s.get("name") == "The image signs")["run"]
    for command in ("keygen", "attest", "verify"):
        assert command in signs, command
    dockerfile = (ROOT / "Dockerfile").read_text()
    assert "scripts/check-signer.sh" not in dockerfile and "SIGNER.sha256" in dockerfile
    assert "python/signer" in (ROOT / ".dockerignore").read_text().splitlines()


# --- the install script of the GitHub Action ------------------------------------------------------------
def _action_tree(tmp_path: Path, served: "dict[str, bytes]") -> dict:
    """A stand-in for curl that serves `served`, and for python that records each pip call."""
    action = tmp_path / "action"
    (action / "python").mkdir(parents=True)
    (action / "python" / "pyproject.toml").write_text(f'[project]\nname = "asclepius-scan"\nversion = "{VERSION}"\n')
    (action / "scripts").mkdir()
    (action / "scripts" / "action-install.sh").write_text((SCRIPTS / "action-install.sh").read_text())
    web = tmp_path / "web"
    web.mkdir()
    for name, data in served.items():
        (web / name).write_bytes(data)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "curl").write_text(f'#!/bin/sh\nout=; url=\nwhile [ $# -gt 0 ]; do case "$1" in -o) out=$2; shift ;; '
                                  f'-*) ;; *) url=$1 ;; esac; shift; done\nf="{web}/${{url##*/}}"\n'
                                  f'[ -f "$f" ] || exit 22\ncp "$f" "$out"\n')
    (bin_dir / "curl").chmod(0o755)
    log = tmp_path / "pip.log"
    (bin_dir / "python").write_text(f'#!/bin/sh\nif [ "$1" = -m ] && [ "$2" = pip ]; then echo "$*" >> "{log}"; '
                                    f'exit 0; fi\nexec "{sys.executable}" "$@"\n')
    (bin_dir / "python").chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "ACTION_PATH": str(action),
           "ASC_RELEASE_BASE": "https://example.invalid/releases/download"}
    return {"env": env, "log": log, "script": action / "scripts" / "action-install.sh", "action": action}


def _wheel_name(platform: str) -> str:
    return f"asclepius_scan-{VERSION}-py3-none-{PLATFORMS[platform]}.whl"


def _install(tree: dict, ref: str, runner_os: str, arch: str):
    env = {**tree["env"], "ACTION_REF": ref, "RUNNER_OS": runner_os, "RUNNER_ARCH": arch}
    return subprocess.run(["sh", str(tree["script"])], capture_output=True, text=True, env=env)


@pytest.mark.parametrize("runner_os, arch, platform", [("Linux", "X64", "linux-amd64"),
                                                        ("Linux", "ARM64", "linux-arm64"),
                                                        ("macOS", "ARM64", "darwin-arm64")])
def test_the_action_installs_the_platform_wheel_of_its_release(runner_os, arch, platform, tmp_path):
    wheel = b"the wheel of " + platform.encode()
    sums = "".join(f"{_sha(b'the wheel of ' + p.encode())}  {_wheel_name(p)}\n" for p in PLATFORMS)
    tree = _action_tree(tmp_path, {_wheel_name(platform): wheel, "SHA256SUMS": sums.encode()})
    result = _install(tree, f"v{VERSION}", runner_os, arch)
    assert result.returncode == 0, result.stderr
    (call,) = tree["log"].read_text().splitlines()
    assert call.startswith("-m pip install") and call.endswith(_wheel_name(platform))
    assert str(tree["action"] / "python") not in call


def test_the_action_refuses_a_wheel_with_another_checksum(tmp_path):
    sums = f"{'0' * 64}  {_wheel_name('linux-amd64')}\n"
    tree = _action_tree(tmp_path, {_wheel_name("linux-amd64"): b"changed", "SHA256SUMS": sums.encode()})
    result = _install(tree, f"v{VERSION}", "Linux", "X64")
    assert result.returncode == 1 and "checksum" in result.stderr
    assert not tree["log"].exists()


def test_the_action_refuses_a_release_with_no_wheel_for_the_runner(tmp_path):
    tree = _action_tree(tmp_path, {"SHA256SUMS": b""})
    result = _install(tree, f"v{VERSION}", "Linux", "X64")
    assert result.returncode == 1 and _wheel_name("linux-amd64") in result.stderr
    assert not tree["log"].exists()


@pytest.mark.parametrize("ref, runner_os, arch", [("main", "Linux", "X64"), ("0123456789abcdef0123456789abcdef01234567",
                                                                             "Linux", "X64"),
                                                  (f"v{VERSION}", "Windows", "X64"), (f"v{VERSION}", "macOS", "X64"),
                                                  ("v9.9.9", "Linux", "X64"), ("", "Linux", "X64")])
def test_the_action_installs_from_source_where_no_release_wheel_fits(ref, runner_os, arch, tmp_path):
    """A branch, a commit or another version: the code of that ref, from source. It scans, and its
    signing commands refuse. The step says so."""
    tree = _action_tree(tmp_path, {})
    result = _install(tree, ref, runner_os, arch)
    assert result.returncode == 0, result.stderr
    assert "::notice::" in result.stdout and "does not sign" in result.stdout
    (call,) = tree["log"].read_text().splitlines()
    assert call == f"-m pip install {tree['action'] / 'python'}"


def test_the_action_runs_the_install_script():
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    install = next(s for s in action["runs"]["steps"] if s.get("name") == "Install asclepius")
    assert install["run"].strip() == 'sh "$ACTION_PATH/scripts/action-install.sh"'
    assert install["env"]["ACTION_REF"] == "${{ github.action_ref }}"
    assert install["env"]["RUNNER_OS"] == "${{ runner.os }}" and install["env"]["RUNNER_ARCH"] == "${{ runner.arch }}"


def test_each_pull_request_builds_the_image_and_it_signs():
    ci = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())["jobs"]["image"]
    assert ci["name"] == "container image (linux/amd64)" and ci["needs"] == "signer"
    runs = _runs(ci)
    for command in ("keygen", "attest", "verify"):
        assert f"asclepius:ci {command}" in runs, command
    assert 'grep -q "CMVP #5581" verify.txt' in runs
    stops = next(s for s in ci["steps"] if s.get("name") == "an image build with no signer program stops")["run"]
    assert "rm python/src/asclepius/_bin/asclepius-signer" in stops and "exit 1" in stops
