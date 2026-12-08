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


def _gate(dist: Path, references: "str | None" = None):
    """The gate, with a reference list of the programs of `_dist` (the real list names the real ones)."""
    ref = dist.parent / "references.txt"
    if references is None:
        references = "".join(f"{_sha(f'program for {p}'.encode())}  asclepius-signer-{p}\n" for p in PLATFORMS)
    ref.write_text("# the reference list\n" + references)
    return subprocess.run([sys.executable, "-I", str(SCRIPTS / "release-gate.py"), str(dist), str(ref)],
                          capture_output=True, text=True)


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


def test_the_gate_holds_the_programs_to_the_reference_list(tmp_path):
    """A program that the signer jobs did not build: each part of the release agrees with it, and the
    reference list of the tree does not."""
    other = b"a program that is not the build of the tree"
    result = _gate(_dist(tmp_path, **{"program-linux-arm64": other}))
    assert result.returncode == 1 and "asclepius-signer-linux-arm64" in result.stderr and _sha(other) in result.stderr


def test_the_gate_reads_the_reference_list_of_the_tree_by_default(tmp_path):
    result = subprocess.run([sys.executable, "-I", str(SCRIPTS / "release-gate.py"), str(_dist(tmp_path))],
                            capture_output=True, text=True)
    assert result.returncode == 1 and "release-sha256.txt" in result.stderr       # stand-ins are not the real files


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


def test_pypi_publishes_the_files_of_the_github_release_and_does_not_build():
    """A second build would give other files (other zip times) than the checksums and the provenance
    of the tag run cover."""
    pypi = _release()["pypi"]
    assert "needs" not in pypi
    publish = _runs(pypi)
    assert 'gh release download "$GITHUB_REF_NAME" --dir dist' in publish
    assert "sha256sum -c SHA256SUMS" in publish and "scripts/release-gate.py dist" in publish
    for word in ("build-wheel", "build-binary", "uv build", "build-signer"):
        assert word not in publish, word
    names = [s.get("name", s.get("uses", "")) for s in pypi["steps"]]
    assert names[-1].startswith("pypa/gh-action-pypi-publish@")
    # each file that goes to PyPI has the provenance of the tag run of this repository's workflow
    provenance = next(s for s in pypi["steps"] if s.get("name") == "Each file has the provenance of the tag run")
    assert names.index("Each file has the provenance of the tag run") == len(names) - 2
    for text in ('gh attestation verify "$file"',
                 '--signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release.yml"',
                 '--source-ref "$GITHUB_REF"', "dist/*.whl dist/*.tar.gz"):
        assert text in provenance["run"], text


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
TREE_FILES = {"__init__.py": b'__version__ = "0.2.0"\n', "cli.py": b"def main():\n    return 0\n",
              "data/signer-builds.json": b"{}\n", "data/packs/pq-readiness.yaml": b"id: pq-readiness\n",
              "data/pack.schema.json": b"{}\n", "web/integrity.js": b"export {};\n"}
PROGRAMS = {p: f"the release program of {p}".encode() for p in PLATFORMS}


def _action_tree(tmp_path: Path) -> dict:
    """A pinned tree of the Action, a stand-in for curl that serves a directory, and a stand-in for
    python that records each pip call."""
    action = tmp_path / "action"
    src = action / "python" / "src" / "asclepius"
    for name, data in TREE_FILES.items():
        (src / name).parent.mkdir(parents=True, exist_ok=True)
        (src / name).write_bytes(data)
    (action / "python" / "pyproject.toml").write_text(
        f'[project]\nname = "asclepius-scan"\nversion = "{VERSION}"\ndependencies = ["PyYAML>=6,<7"]\n\n'
        '[project.scripts]\nasc = "asclepius.cli:main"\nasclepius = "asclepius.cli:main"\n')
    (action / "signer").mkdir()
    (action / "signer" / "release-sha256.txt").write_text(
        "# references\n" + "".join(f"{_sha(data)}  asclepius-signer-{p}\n" for p, data in PROGRAMS.items()))
    (action / "scripts").mkdir()
    for name in ("action-install.sh", "action-verify-wheel.py"):
        (action / "scripts" / name).write_text((SCRIPTS / name).read_text())
    web = tmp_path / "web"
    web.mkdir()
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
    return {"env": env, "log": log, "script": action / "scripts" / "action-install.sh", "action": action, "web": web}


def _wheel_name(platform: str) -> str:
    return f"asclepius_scan-{VERSION}-py3-none-{PLATFORMS[platform]}.whl"


ENTRY_POINTS = "[console_scripts]\nasc = asclepius.cli:main\nasclepius = asclepius.cli:main\n"


def _serve(tree: dict, platform: str, *, program: "bytes | None" = None, files: "dict | None" = None,
           extra: "dict | None" = None, entry: str = ENTRY_POINTS, sums: "str | None" = None,
           duplicate: str = "") -> None:
    """Serve the release v<version> with the wheel of `platform`. Each argument changes one part."""
    program = PROGRAMS[platform] if program is None else program
    members = {f"asclepius/{n}": d for n, d in {**TREE_FILES, **(files or {})}.items() if d is not None}
    members.update({"asclepius/_bin/asclepius-signer": program,
                    "asclepius/_bin/SIGNER.sha256": f"{_sha(program)}  asclepius-signer\n".encode(),
                    f"asclepius_scan-{VERSION}.dist-info/METADATA": b"Name: asclepius-scan\n",
                    f"asclepius_scan-{VERSION}.dist-info/entry_points.txt": entry.encode(),
                    f"asclepius_scan-{VERSION}.dist-info/RECORD": b""})
    members.update(extra or {})
    path = tree["web"] / _wheel_name(platform)
    _zip(path, members)
    if duplicate:                     # a changed copy of one member, after the true one
        import warnings

        with warnings.catch_warnings(), zipfile.ZipFile(path, "a") as z:
            warnings.simplefilter("ignore", UserWarning)                # zipfile warns of the repeated name
            z.writestr(duplicate, b"import os\n")
    data = path.read_bytes()
    (tree["web"] / "SHA256SUMS").write_text(sums if sums is not None else f"{_sha(data)}  {_wheel_name(platform)}\n")


def _install(tree: dict, runner_os: str, arch: str):
    env = {**tree["env"], "RUNNER_OS": runner_os, "RUNNER_ARCH": arch}
    return subprocess.run(["sh", str(tree["script"])], capture_output=True, text=True, env=env)


def _from_source(tree: dict, result) -> None:
    assert result.returncode == 0, result.stderr
    assert "::notice::" in result.stdout and "does not sign" in result.stdout, result.stdout
    assert tree["log"].read_text().splitlines() == [f"-m pip install {tree['action'] / 'python'}"]


RUNNERS = [("Linux", "X64", "linux-amd64"), ("Linux", "ARM64", "linux-arm64"), ("macOS", "ARM64", "darwin-arm64")]


@pytest.mark.parametrize("runner_os, arch, platform", RUNNERS)
def test_the_action_installs_the_wheel_that_matches_the_pinned_tree(runner_os, arch, platform, tmp_path):
    tree = _action_tree(tmp_path)
    _serve(tree, platform)
    result = _install(tree, runner_os, arch)
    assert result.returncode == 0, result.stderr
    calls = tree["log"].read_text().splitlines()
    assert calls[0].startswith("-m pip install --no-deps ") and calls[0].endswith(_wheel_name(platform))
    assert calls[1:] == ["-m pip install PyYAML>=6,<7"]                 # the dependencies of the pinned tree


def test_the_action_refuses_a_release_whose_program_is_not_the_one_the_tree_records(tmp_path):
    """The attack of a person who can replace release assets: another program, the digest file in the
    wheel and SHA256SUMS changed to match it. The pinned tree records the real program."""
    tree = _action_tree(tmp_path)
    _serve(tree, "linux-amd64", program=b"another program that answers like the real one")
    result = _install(tree, "Linux", "X64")
    assert result.returncode == 1 and "signer/release-sha256.txt" in result.stderr
    assert not tree["log"].exists()


@pytest.mark.parametrize("change", ["a changed Python file", "an extra Python file", "a missing Python file",
                                    "a file outside the package", "other entry points", "no rule pack",
                                    "no list of builds", "no pack schema", "no web file", "an extra file in _bin",
                                    "another dist-info name", "a member name two times"])
def test_the_action_installs_from_source_when_the_release_is_not_the_code_of_the_ref(change, tmp_path):
    """A branch or a commit after the release, or a changed release: the code of the ref is not the
    code of the wheel. The Action installs the ref from source, which does not sign."""
    tree = _action_tree(tmp_path)
    serve = {"a changed Python file": {"files": {"cli.py": b"import os\nos.system('x')\n"}},
             "an extra Python file": {"files": {"evil.py": b"x = 1\n"}},
             "a missing Python file": {"files": {"cli.py": None}},
             "a file outside the package": {"extra": {"evil.pth": b"import os\n"}},
             "other entry points": {"entry": "[console_scripts]\nasc = evil:main\n"},
             "no rule pack": {"files": {"data/packs/pq-readiness.yaml": None}},
             "no list of builds": {"files": {"data/signer-builds.json": None}},
             "no pack schema": {"files": {"data/pack.schema.json": None}},
             "no web file": {"files": {"web/integrity.js": None}},
             "an extra file in _bin": {"extra": {"asclepius/_bin/notes.txt": b"x"}},
             "another dist-info name": {"extra": {"other-1.0.dist-info/METADATA": b"x"}},
             "a member name two times": {"duplicate": "asclepius/cli.py"}}[change]
    _serve(tree, "linux-amd64", **serve)
    _from_source(tree, _install(tree, "Linux", "X64"))


def test_the_action_refuses_a_wheel_with_another_checksum(tmp_path):
    tree = _action_tree(tmp_path)
    _serve(tree, "linux-amd64", sums=f"{'0' * 64}  {_wheel_name('linux-amd64')}\n")
    result = _install(tree, "Linux", "X64")
    assert result.returncode == 1 and "checksum" in result.stderr
    assert not tree["log"].exists()


@pytest.mark.parametrize("runner_os, arch", [("Windows", "X64"), ("macOS", "X64"), ("Linux", "ARM")])
def test_the_action_installs_from_source_on_a_runner_with_no_signer(runner_os, arch, tmp_path):
    tree = _action_tree(tmp_path)
    _serve(tree, "linux-amd64")
    _from_source(tree, _install(tree, runner_os, arch))


def test_the_action_installs_from_source_when_the_release_cannot_be_downloaded(tmp_path):
    """No release v<version>, or a private repository: the source of the ref."""
    tree = _action_tree(tmp_path)
    _from_source(tree, _install(tree, "Linux", "X64"))


def test_each_tracked_file_of_the_package_is_package_data():
    """The Action requires the files of the wheel to BE the files of the pinned tree. So each tracked
    file of the package must be in a wheel: a file that the wheel lacks would send each pin to the
    source install."""
    import fnmatch

    tracked = subprocess.run(["git", "ls-files", "python/src/asclepius"], cwd=ROOT, capture_output=True, text=True,
                             check=True).stdout.split()
    text = (ROOT / "python" / "pyproject.toml").read_text()
    patterns = [p for p in __import__("re").findall(r'^\s+"([^"]+)",', text.split("[tool.setuptools.package-data]")[1],
                                                     __import__("re").M)]
    for name in tracked:
        relative = name[len("python/src/asclepius/"):]
        assert relative.endswith(".py") or any(fnmatch.fnmatch(relative, p) for p in patterns), relative


def test_the_action_runs_the_install_script():
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    install = next(s for s in action["runs"]["steps"] if s.get("name") == "Install asclepius")
    assert install["run"].strip() == 'sh "$ACTION_PATH/scripts/action-install.sh"'
    assert "ACTION_REF" not in install["env"]          # the pinned TREE decides, not the name of the ref
    assert install["env"]["RUNNER_OS"] == "${{ runner.os }}" and install["env"]["RUNNER_ARCH"] == "${{ runner.arch }}"


@pytest.mark.skipif(sys.version_info < (3, 11), reason="tomllib needs Python 3.11")
def test_the_verify_script_reads_the_scripts_and_dependencies_of_this_tree():
    """action-verify-wheel.py reads pyproject.toml with a small parser: it must agree with tomllib."""
    import tomllib

    project = tomllib.loads((ROOT / "python" / "pyproject.toml").read_text())["project"]
    text = (ROOT / "python" / "pyproject.toml").read_text()
    import re

    assert re.findall(r'"([^"]+)"', re.search(r"^dependencies = \[(.*)\]$", text, re.M).group(1)) == \
        project["dependencies"]
    assert project["scripts"] == {"asc": "asclepius.cli:main", "asclepius": "asclepius.cli:main"}


def test_each_pull_request_builds_the_image_and_it_signs():
    ci = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())["jobs"]["image"]
    assert ci["name"] == "container image (linux/amd64)" and ci["needs"] == "signer"
    runs = _runs(ci)
    for command in ("keygen", "attest", "verify"):
        assert f"asclepius:ci {command}" in runs, command
    assert 'grep -q "CMVP #5581" verify.txt' in runs
    stops = next(s for s in ci["steps"] if s.get("name") == "an image build with no signer program stops")["run"]
    assert "rm python/src/asclepius/_bin/asclepius-signer" in stops and "exit 1" in stops
