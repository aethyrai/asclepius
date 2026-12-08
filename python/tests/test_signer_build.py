"""The build of the signer program: the scripts refuse each mismatch, and CI runs them on each platform.

The tests RUN the scripts. A stand-in `go` and a stand-in Go tree take the place of the real toolchain,
so the tests need no Go. Where the pinned Go is on PATH, the last tests build and run the real program.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
CERTIFIED_ARCHIVE = "v1.26.0-cd900eea.zip"
CERTIFIED_DIGEST = "9d85129ac28dfceee1634777673d2f712557d16da31534e608dd36a507be2912"
CERTIFIED_LINE = "v1.26.0-cd900eea"
GO_VERSION = (ROOT / "signer" / "GO_VERSION").read_text().strip()
PLATFORMS = {"linux/amd64": "linux-amd64", "linux/arm64": "linux-arm64", "darwin/arm64": "darwin-arm64"}

FAKE_GO = r"""#!/bin/sh
# A stand-in for the go command. It records each call and builds a stand-in program.
printf '%s|CGO_ENABLED=%s|GOFIPS140=%s|GOOS=%s|GOARCH=%s|GOFLAGS=%s|GOTOOLCHAIN=%s|GOPROXY=%s|GOENV=%s\n' \
  "$*" "${CGO_ENABLED-unset}" "${GOFIPS140-unset}" "${GOOS-unset}" "${GOARCH-unset}" "${GOFLAGS-unset}" \
  "${GOTOOLCHAIN-unset}" "${GOPROXY-unset}" "${GOENV-unset}" >> "$FAKE_LOG"
printf '%s\n%s\n' "${GOMODCACHE-unset}" "${GOCACHE-unset}" > "$FAKE_LOG.caches"
[ ! -d "${GOMODCACHE-/nonexistent}" ] || { mkdir -p "$GOMODCACHE/m"; : > "$GOMODCACHE/m/f"; chmod 555 "$GOMODCACHE/m"; }
case "$1" in
  env) printf '%s\n' "$FAKE_GOROOT" ;;
  build)
    out=
    while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done
    printf '#!/bin/sh\ncat <<"EOF"\n%s\nEOF\n' "$FAKE_INFO" > "$out"
    chmod +x "$out" ;;
  version)
    if [ "${2-}" = -m ]; then printf '%s: go1.27.4\n\tpath\tx\n\tbuild\tGOFIPS140=%s\n' "$3" "$FAKE_LINE"
    else printf 'go version %s linux/amd64\n' "$FAKE_VERSION"; fi ;;
esac
"""


def _info(**changes) -> str:
    info = {"program": "asclepius-signer", "program_version": "0.2.0", "algorithm": "ML-DSA-65",
            "module": "Go Cryptographic Module", "module_version": "v1.26.0", "module_build": CERTIFIED_LINE,
            "certificate": "CMVP #5581", "fips140_enabled": True, "release": True, "go_version": "go1.27.4",
            "platform": "linux/amd64", "ready": True, "reason": ""}
    info.update(changes)
    return json.dumps(info, separators=(",", ":"))


class Tree:
    """A copy of the scripts beside a stand-in signer directory, a stand-in Go tree and a stand-in go."""

    def __init__(self, tmp: Path, archive: "bytes | None" = b"the stand-in archive", accept_stand_in: bool = False):
        self.root = tmp / "tree"
        (self.root / "scripts").mkdir(parents=True)
        (self.root / "signer").mkdir()
        shutil.copy(ROOT / "signer" / "GO_VERSION", self.root / "signer" / "GO_VERSION")
        for name in ("build-signer.sh", "install-go.sh"):
            text = (SCRIPTS / name).read_text()
            if accept_stand_in and name == "build-signer.sh":
                # ONE constant of the copy changes: the digest. So a test can go past the digest check
                # with a stand-in archive. The script that ships has the digest of the certificate.
                assert text.count(CERTIFIED_DIGEST) == 1
                text = text.replace(CERTIFIED_DIGEST, hashlib.sha256(archive or b"").hexdigest())
            (self.root / "scripts" / name).write_text(text)
        self.goroot = tmp / "goroot"
        (self.goroot / "lib" / "fips140").mkdir(parents=True)
        (self.goroot / "lib" / "fips140" / "v1.26.0.zip").write_bytes(b"the archive of the Go release")
        if archive is not None:
            (self.goroot / "lib" / "fips140" / CERTIFIED_ARCHIVE).write_bytes(archive)
        self.bin = tmp / "bin"
        self.bin.mkdir()
        (self.bin / "go").write_text(FAKE_GO)
        (self.bin / "go").chmod(0o755)
        self.log = tmp / "go.log"
        self.log.write_text("")
        self.out = tmp / "out"

    def build(self, *args: str, info: "str | None" = None, line: str = CERTIFIED_LINE, **env: str):
        environ = {**os.environ, "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}", "FAKE_GOROOT": str(self.goroot),
                   "FAKE_LOG": str(self.log), "FAKE_INFO": info if info is not None else _info(), "FAKE_LINE": line,
                   "FAKE_VERSION": f"go{GO_VERSION}", **env}
        environ.pop("GO", None)
        return subprocess.run(["sh", str(self.root / "scripts" / "build-signer.sh"), *args, str(self.out)],
                              capture_output=True, text=True, env=environ)

    def builds(self) -> "list[str]":
        return [ln for ln in self.log.read_text().splitlines() if ln.startswith("build ")]

    def outputs(self) -> "list[str]":
        return sorted(p.name for p in self.out.iterdir()) if self.out.exists() else []


def _refused(result, *texts: str) -> None:
    assert result.returncode == 1, (result.returncode, result.stdout, result.stderr)
    lines = result.stderr.strip().splitlines()
    assert len(lines) == 1 and lines[0].startswith("build-signer: "), result.stderr
    for text in texts:
        assert text in lines[0], (text, lines[0])


# --- release mode ----------------------------------------------------------------------------------
def test_release_mode_refuses_a_go_with_no_certified_archive(tmp_path):
    tree = Tree(tmp_path, archive=None)
    _refused(tree.build(), CERTIFIED_ARCHIVE)
    assert tree.builds() == [] and tree.outputs() == []


def test_release_mode_refuses_an_archive_with_other_bytes(tmp_path):
    tree = Tree(tmp_path, archive=b"not the certified bytes")       # the script that ships: the real digest
    _refused(tree.build(), "digest", CERTIFIED_ARCHIVE)
    assert tree.builds() == [] and tree.outputs() == []


def test_the_script_holds_the_digest_of_the_certificate():
    script = (SCRIPTS / "build-signer.sh").read_text()
    assert script.count(CERTIFIED_DIGEST) == 1
    assert len(re.findall(r"\b[0-9a-f]{64}\b", script)) == 1     # no second digest that the script could accept


def test_release_mode_refuses_the_wrong_build_line(tmp_path):
    for line in ("v1.26.0", "v1.0.0-c2097c7c", "latest", "v1.26.0-cd900eeab", ""):
        tree = Tree(tmp_path / (line or "empty"), accept_stand_in=True)
        _refused(tree.build(line=line), "GOFIPS140=" + CERTIFIED_LINE)
        assert len(tree.builds()) == 1 and tree.outputs() == [], line


def test_release_mode_refuses_a_program_that_is_not_ready(tmp_path):
    cases = {"not-ready": _info(ready=False, reason="FIPS 140-3 mode is off"), "development": _info(release=False),
             "no-certificate": _info(certificate=None), "another-build": _info(module_build="v1.26.0"),
             "not-json": "ready", "empty": ""}
    for name, info in cases.items():
        tree = Tree(tmp_path / name, accept_stand_in=True)
        _refused(tree.build(info=info), "info")
        assert tree.outputs() == [], name


def test_release_mode_writes_the_program_and_its_digest(tmp_path):
    tree = Tree(tmp_path, accept_stand_in=True)
    result = tree.build(GOOS="windows", GOARCH="386", GOFLAGS="-tags=devmodule", GOTOOLCHAIN="go1.20",
                        GOPROXY="https://proxy.example")
    assert result.returncode == 0, result.stderr
    assert tree.outputs() == ["SIGNER.sha256", "asclepius-signer"]
    program = tree.out / "asclepius-signer"
    assert os.access(program, os.X_OK)
    assert (tree.out / "SIGNER.sha256").read_text() == \
        f"{hashlib.sha256(program.read_bytes()).hexdigest()}  asclepius-signer\n"
    (call,) = tree.builds()
    args, *env = call.split("|")
    assert "-trimpath" in args.split() and "-buildvcs=false" in args.split()
    assert "devmodule" not in args                                   # a release build has no development tag
    # the setting of the caller does not reach the build: no cross build, no flags from outside
    # and the build cannot reach the network or take another toolchain
    assert env == ["CGO_ENABLED=0", "GOFIPS140=v1.26.0", "GOOS=unset", "GOARCH=unset", "GOFLAGS=",
                   "GOTOOLCHAIN=local", "GOPROXY=off", "GOENV=off"]


@pytest.mark.parametrize("mode", [[], ["--dev"]])
def test_the_build_uses_its_own_empty_caches_and_removes_them(tmp_path, mode):
    """The Go command compiles the module from its module cache, and does not compare that copy with
    the archive again. So the script gives each build a new, empty cache: the archive that it hashed
    is then the one source of the module."""
    tree = Tree(tmp_path, accept_stand_in=True)
    callers = tmp_path / "the-callers-cache"
    callers.mkdir()
    info = _info(release=False, certificate=None) if mode else _info()
    result = tree.build(*mode, info=info, GOMODCACHE=str(callers), GOCACHE=str(callers), GOENV=str(callers / "env"))
    assert result.returncode == 0, result.stderr
    modcache, gocache = Path(str(tree.log) + ".caches").read_text().split()
    assert modcache != gocache and "unset" not in (modcache, gocache)
    for cache in (Path(modcache), Path(gocache)):
        assert callers not in cache.parents and cache != callers
        assert not cache.exists() and not cache.parent.exists()      # removed, with its read-only files
    assert list(callers.iterdir()) == []

@pytest.mark.parametrize("mode", [[], ["--dev"]])
def test_a_go_that_is_not_the_pinned_version_stops_the_build(tmp_path, mode):
    for version in ("go1.27.3", "go1.26.8", "go1.28.0", f"go{GO_VERSION}1", "devel +abc"):
        tree = Tree(tmp_path / version.replace(" ", "_"), accept_stand_in=True)
        _refused(tree.build(*mode, FAKE_VERSION=version), version, f"go{GO_VERSION}", "signer/GO_VERSION")
        assert tree.builds() == [] and tree.outputs() == []


def test_a_failed_build_keeps_the_files_of_an_earlier_build(tmp_path):
    tree = Tree(tmp_path, accept_stand_in=True)
    assert tree.build().returncode == 0
    before = {name: (tree.out / name).read_bytes() for name in tree.outputs()}
    _refused(tree.build(line="v1.26.0"), "GOFIPS140")
    assert {name: (tree.out / name).read_bytes() for name in tree.outputs()} == before


# --- development mode ------------------------------------------------------------------------------
def test_dev_mode_builds_with_the_tag_from_the_certified_archive(tmp_path):
    tree = Tree(tmp_path, accept_stand_in=True)
    result = tree.build("--dev", info=_info(release=False, certificate=None))
    assert result.returncode == 0, result.stderr
    assert tree.outputs() == ["SIGNER.sha256", "asclepius-signer"]
    args = tree.builds()[0].split("|")[0].split()
    assert args[args.index("-tags") + 1] == "devmodule"


def test_dev_mode_does_the_same_checks_of_the_archive_and_the_build_line(tmp_path):
    """A development build is the same source and the same archive. It differs by its tag only."""
    tree = Tree(tmp_path / "no-archive", archive=None)
    _refused(tree.build("--dev", info=_info(release=False, certificate=None)), CERTIFIED_ARCHIVE)
    assert tree.builds() == []
    tree = Tree(tmp_path / "other-bytes", archive=b"not the certified bytes")
    _refused(tree.build("--dev", info=_info(release=False, certificate=None)), "digest")
    for line in ("v1.26.0", "v1.0.0-c2097c7c", "latest"):
        tree = Tree(tmp_path / line, accept_stand_in=True)
        _refused(tree.build("--dev", info=_info(release=False, certificate=None), line=line),
                 "GOFIPS140=" + CERTIFIED_LINE)
        assert tree.outputs() == []


def test_dev_mode_never_gives_a_release_program(tmp_path):
    tree = Tree(tmp_path / "release-true", accept_stand_in=True)
    _refused(tree.build("--dev", info=_info()), "info")
    assert tree.outputs() == []
    tree = Tree(tmp_path / "names-certificate", accept_stand_in=True)
    _refused(tree.build("--dev", info=_info(release=False)), "info")
    tree = Tree(tmp_path / "not-ready", accept_stand_in=True)
    _refused(tree.build("--dev", info=_info(release=False, certificate=None, ready=False)), "info")


def test_usage_errors_are_exit_2(tmp_path):
    tree = Tree(tmp_path)
    script = str(tree.root / "scripts" / "build-signer.sh")
    for args in ([], ["--dev"], ["a", "b"], ["--release", "a"], ["--dev", "a", "b"]):
        result = subprocess.run(["sh", script, *args], capture_output=True, text=True, cwd=tmp_path)
        assert result.returncode == 2 and "usage" in result.stderr, args
    assert tree.builds() == []


def test_no_go_is_one_line(tmp_path):
    tree = Tree(tmp_path)
    environ = {**os.environ, "GO": str(tmp_path / "absent-go")}
    result = subprocess.run(["sh", str(tree.root / "scripts" / "build-signer.sh"), str(tree.out)],
                            capture_output=True, text=True, env=environ)
    _refused(result, "absent-go")


# --- the pinned Go -----------------------------------------------------------------------------------
def test_go_is_pinned_with_a_checksum_for_each_platform():
    assert re.fullmatch(r"1\.\d+\.\d+", GO_VERSION)
    lines = [ln.split() for ln in (ROOT / "signer" / "go-checksums.txt").read_text().splitlines()
             if ln.strip() and not ln.startswith("#")]
    assert sorted(name for _, name in lines) == sorted(f"go{GO_VERSION}.{p}.tar.gz" for p in PLATFORMS.values())
    assert all(re.fullmatch(r"[0-9a-f]{64}", digest) for digest, _ in lines)
    assert (ROOT / "signer" / "go.mod").read_text().split("\ngo ")[1].strip() == ".".join(GO_VERSION.split(".")[:2])


def _go_archive(path: Path, payload: bytes = b"#!/bin/sh\necho go\n") -> str:
    source = path.parent / "src" / "go" / "bin"
    source.mkdir(parents=True)
    (source / "go").write_bytes(payload)
    (source / "go").chmod(0o755)
    with tarfile.open(path, "w:gz") as tar:
        tar.add(path.parent / "src" / "go", arcname="go")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _install_go(tree: Tree, base: Path, dest: Path):
    return subprocess.run(["sh", str(tree.root / "scripts" / "install-go.sh"), str(dest)], capture_output=True,
                          text=True, env={**os.environ, "GO_DL_BASE": base.as_uri()})


def _host_archive_name() -> str:
    machine = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(os.uname().machine, os.uname().machine)
    return f"go{GO_VERSION}.{os.uname().sysname.lower()}-{machine}.tar.gz"


def test_install_go_refuses_a_download_with_another_checksum(tmp_path):
    tree = Tree(tmp_path)
    served = tmp_path / "served"
    served.mkdir()
    digest = _go_archive(served / _host_archive_name())
    (tree.root / "signer" / "go-checksums.txt").write_text(f"{'0' * 64}  {_host_archive_name()}\n")
    result = _install_go(tree, served, tmp_path / "dest")
    assert result.returncode == 1 and "checksum" in result.stderr and digest in result.stderr
    assert not (tmp_path / "dest" / "go").exists()


def test_install_go_refuses_a_platform_with_no_checksum(tmp_path):
    tree = Tree(tmp_path)
    served = tmp_path / "served"
    served.mkdir()
    _go_archive(served / _host_archive_name())
    (tree.root / "signer" / "go-checksums.txt").write_text(f"{'0' * 64}  go{GO_VERSION}.plan9-386.tar.gz\n")
    result = _install_go(tree, served, tmp_path / "dest")
    assert result.returncode == 1 and "no checksum" in result.stderr
    assert not (tmp_path / "dest" / "go").exists()


def test_install_go_unpacks_a_download_with_the_recorded_checksum(tmp_path):
    tree = Tree(tmp_path)
    served = tmp_path / "served"
    served.mkdir()
    digest = _go_archive(served / _host_archive_name())
    (tree.root / "signer" / "go-checksums.txt").write_text(f"# a note\n{digest}  {_host_archive_name()}\n")
    result = _install_go(tree, served, tmp_path / "dest")
    assert result.returncode == 0, result.stderr
    assert os.access(tmp_path / "dest" / "go" / "bin" / "go", os.X_OK)
    assert result.stdout.strip() == str(tmp_path / "dest" / "go" / "bin")


# --- the workflow ------------------------------------------------------------------------------------
def _ci() -> dict:
    return yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())["jobs"]


NOT_ON_A_PULL_REQUEST = [{"os": "macos-latest", "python": "3.9"}, {"os": "macos-latest", "python": "3.14"}]
MATRIX_EXCLUDE = ("${{ fromJSON(github.event_name == 'pull_request' && '" + json.dumps(NOT_ON_A_PULL_REQUEST)
                  + "' || '[]') }}")
SIGNER_OF_THE_RUNNER = "${{ matrix.os == 'macos-latest' && 'signer-darwin-arm64' || 'signer-linux-amd64' }}"


def _names(job: dict, event: str = "push") -> "list[str]":
    """The check names that a job gives for an event: one for each row of its matrix."""
    matrix = job.get("strategy", {}).get("matrix")
    if not matrix:
        return [job["name"]]
    if "os" in matrix:
        assert matrix["os"] == ["ubuntu-latest", "macos-latest"] and matrix["exclude"] == MATRIX_EXCLUDE
        assert "include" not in matrix
        left_out = NOT_ON_A_PULL_REQUEST if event == "pull_request" else []
        rows = [{"os": o, "python": p} for o in matrix["os"] for p in matrix["python"]
                if {"os": o, "python": p} not in left_out]
    else:
        rows = matrix["include"]
    return [re.sub(r"\$\{\{ matrix\.(\w+) \}\}", lambda m, row=row: str(row[m.group(1)]), job["name"]) for row in rows]


PYTHON_JOBS = ["lint + types + coverage", "native accelerator parity"] + [
    f"test py{python} / {runner}" for runner in ("ubuntu-latest", "macos-latest") for python in ("3.9", "3.12", "3.14")]


def test_the_test_jobs_name_each_skipped_test():
    runs = [s.get("run", "") for s in _ci()["test"]["steps"]]
    assert "uv run pytest -q -rs" in runs


def test_a_pull_request_runs_one_macos_test_job_and_main_runs_each():
    """macOS minutes of a private repository count ten times. So a pull request runs the test jobs on
    Linux for each Python version and on macOS for Python 3.12. A push to main and a manual run add
    Python 3.9 and 3.14 on macOS. The signer job runs on each platform for each event."""
    job = _ci()["test"]
    assert sorted(_names(job, "pull_request")) == sorted(
        [f"test py{p} / ubuntu-latest" for p in ("3.9", "3.12", "3.14")] + ["test py3.12 / macos-latest"])
    assert sorted(_names(job, "push")) == sorted(n for n in PYTHON_JOBS if n.startswith("test py"))
    assert "macos-15" in {row["runner"] for row in _ci()["signer"]["strategy"]["matrix"]["include"]}
    assert "if" not in _ci()["signer"]
    text = " ".join((ROOT / "CONTRIBUTING.md").read_text().split())
    assert ("A pull request runs the tests on Linux with each Python version, and on macOS with Python 3.12. "
            "A push to `main` adds Python 3.9 and 3.14 on macOS.") in text


def test_ci_requires_the_signer_and_node_in_each_python_job():
    jobs = _ci()
    seen = []
    for job in jobs.values():
        names = _names(job)
        if not set(names) & set(PYTHON_JOBS):
            continue
        seen += names
        assert job["needs"] == "signer", names
        env = job["env"]
        assert env["ASCLEPIUS_REQUIRE_SIGNER"] == "1" and env["ASCLEPIUS_REQUIRE_NODE"] == "1", names
        steps = job["steps"]
        uses = [s.get("uses", "").split("@")[0] for s in steps]
        assert "actions/setup-node" in uses, names
        download = steps[uses.index("actions/download-artifact")]
        assert download["with"]["path"] == "python/src/asclepius/_bin", names
        # the program of the platform of the runner: ubuntu-latest is x86-64, macos-latest is Apple silicon
        if "strategy" in job:
            assert download["with"]["name"] == SIGNER_OF_THE_RUNNER
        else:
            assert job["runs-on"] == "ubuntu-latest" and download["with"]["name"] == "signer-linux-amd64", names
        runs = " ".join(s.get("run", "") for s in steps)
        assert "chmod 755 src/asclepius/_bin/asclepius-signer" in runs, names      # an artifact loses the bit
        # the program is in place before the first test runs
        first_test = next(i for i, s in enumerate(steps) if "pytest" in s.get("run", ""))
        assert uses.index("actions/download-artifact") < first_test, names
    assert sorted(seen) == sorted(PYTHON_JOBS)        # the job names are required checks: they do not change


def test_ci_builds_and_runs_the_signer_on_each_platform():
    job = _ci()["signer"]
    assert sorted(_names(job)) == sorted(f"signer ({p})" for p in PLATFORMS)
    rows = {row["platform"]: row for row in job["strategy"]["matrix"]["include"]}
    assert {p: rows[p]["artifact"] for p in rows} == {p: f"signer-{a}" for p, a in PLATFORMS.items()}
    # each platform on its own runner, and each runner a NAMED image: a label such as ubuntu-latest moves
    # to a new image with no change in the repository, and the record of the certificate names the image
    runners = {p: rows[p]["runner"] for p in rows}
    assert runners == {"linux/amd64": "ubuntu-24.04", "linux/arm64": "ubuntu-24.04-arm", "darwin/arm64": "macos-15"}
    record = (ROOT / "docs" / "standards" / "cmvp-5581-go-cryptographic-module.md").read_text()
    for platform, runner in runners.items():
        assert f"| `{platform}` | `{runner}` |" in record, runner
    assert job["runs-on"] == "${{ matrix.runner }}" and job["strategy"]["fail-fast"] is False
    assert job["env"] == {"GOTOOLCHAIN": "local", "GOPROXY": "off", "GOFLAGS": ""}
    steps = {s["name"]: s for s in job["steps"] if "name" in s}
    text = json.dumps(job)
    fat = steps["keygen on a file system with no hard links (FAT)"]
    assert "mkfs.vfat" in fat["run"] and "cannot keep the secret key private" in fat["run"]
    assert "GOOS" not in text and "GOARCH" not in text and "qemu" not in text.lower()     # no cross build
    assert "scripts/install-go.sh" in steps["Go from go.dev, with its checksum"]["run"]
    assert "setup-go" not in text
    test = steps["go vet and go test, both forms"]["run"]
    assert "go vet ./..." in test and "go test" in test and "-tags devmodule" in test
    assert "GOFIPS140=v1.26.0 go test" in test
    platform = steps["the platform of this runner is the platform of the job"]["run"]
    assert platform.count("${{ matrix.platform }}") == 1
    assert 'go version | grep -q "go$(cat signer/GO_VERSION) "' in platform      # the pinned Go is first on PATH
    assert "apt-get update" in steps["keygen on a file system with no hard links (FAT)"]["run"]
    # the six steps, each of which fails the job
    release = steps["1. the release build, two times, with the same result"]["run"]
    assert release.count("sh scripts/build-signer.sh") == 2 and "--dev" not in release
    assert 'cmp signer-out/asclepius-signer "$RUNNER_TEMP/second/asclepius-signer"' in release
    for text in ('"release":true', '"certificate":"CMVP #5581"', '"module_build":"v1.26.0-cd900eea"', '"ready":true',
                 "GOFIPS140=v1.26.0-cd900eea$"):
        assert text in release, text
    dev = steps["2. the development build is not a release program, and it passes the same direct check"]["run"]
    assert "scripts/build-signer.sh --dev" in dev and '"release":false' in dev and '"certificate":null' in dev
    assert "signer-out" not in dev                 # a development build never goes to the Python jobs
    assert "scripts/check-signer.sh" in dev
    with_dev = steps["the signing tests with the development build"]
    assert with_dev["if"] == "matrix.platform == 'linux/amd64'" and with_dev["env"] == {"ASCLEPIUS_REQUIRE_SIGNER": "1"}
    for name in ("test_signer_exec.py", "test_signing_client.py", "test_statement_v3.py", "test_signer_cross.py"):
        assert f"tests/{name}" in with_dev["run"], name
    assert "rm -r src/asclepius/_bin" in with_dev["run"]
    assert "signer/release-sha256.txt" in release and 'if [ "$got" != "$want" ]' in release
    wheel = steps["the platform wheel signs after a real install"]
    assert "if" not in wheel and wheel["env"] == {"ASCLEPIUS_E2E": "1"} and "tests/test_wheel.py" in wheel["run"]
    # the wheel holds the same release program that the Python jobs get
    assert "cmp src/asclepius/_bin/asclepius-signer ../signer-out/asclepius-signer" in wheel["run"]
    names = [s.get("name", s.get("uses", "")) for s in job["steps"]]
    assert names.index("the platform wheel signs after a real install") < \
        names.index("6. keep the program for the Python jobs")
    direct = steps["3. and 4. keygen, sign and verify, and the refusal with FIPS 140-3 mode off"]
    assert "scripts/check-signer.sh" in direct["run"]
    other = steps["5. a build of another module version makes no key"]["run"]
    assert "GOFIPS140=v1.0.0" in other and "keygen" in other
    upload = steps["6. keep the program for the Python jobs"]
    assert upload["uses"].startswith("actions/upload-artifact@") and upload["with"]["name"] == "${{ matrix.artifact }}"
    assert upload["with"]["if-no-files-found"] == "error"
    assert all(not s.get("continue-on-error") for s in job["steps"]) and not job.get("continue-on-error")


def test_a_push_to_a_pull_request_branch_runs_the_workflow_one_time():
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
    triggers = workflow[True]                       # YAML reads the key `on` as true
    # workflow_dispatch: a manual run of a branch. It is not a pull request event, so it runs the macOS
    # test jobs too. That is the way to run them before a merge.
    assert triggers == {"push": {"branches": ["main"]}, "pull_request": None, "workflow_dispatch": None}


def test_a_new_push_to_a_pull_request_cancels_the_run_before_it():
    """Each push to a pull request starts a run. Without this group the run of the head before it goes
    on, and its macOS jobs are paid for. A run on main is never cancelled."""
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
    assert workflow["concurrency"] == {
        "group": "${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}",
        "cancel-in-progress": "${{ github.event_name == 'pull_request' }}"}


def test_each_action_is_pinned_to_a_commit():
    for job in _ci().values():
        for step in job["steps"]:
            if "uses" in step:
                assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", step["uses"]), step["uses"]


# --- the record --------------------------------------------------------------------------------------
def test_the_record_of_the_certificate_has_each_field():
    record = (ROOT / "docs" / "standards" / "cmvp-5581-go-cryptographic-module.md").read_text()
    flat = " ".join(record.split())
    for text in ("https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581",
                 "Active", "2031-11-12", "2026-11-13", "2026-11-20",
                 "7e2d99511cae84fe6ebe8acc4c2534a272c04c9fcb540caa4c8c1133c1a110ea",       # the security policy
                 CERTIFIED_ARCHIVE, CERTIFIED_DIGEST, "build GOFIPS140=v1.26.0-cd900eea",
                 "shall be used unmodified in the build process",
                 "linux/amd64", "linux/arm64", "darwin/arm64",
                 "`fips140_enabled`", "crypto/fips140.Enabled()", "ServiceIndicator()",
                 "externally loaded", "asclepius does not examine your environment", "empty module cache"):
        assert text in flat, text
    index = (ROOT / "docs" / "standards" / "README.md").read_text()
    assert "cmvp-5581-go-cryptographic-module.md" in index
    assert "docs/standards/cmvp-5581-go-cryptographic-module.md" in (ROOT / "signer" / "constants.go").read_text()


def test_the_documents_say_how_to_build_the_signer():
    contributing = " ".join((ROOT / "CONTRIBUTING.md").read_text().split())
    for text in ("scripts/build-signer.sh --dev", "ASCLEPIUS_DEV_SIGNER=1", "signer/GO_VERSION", "go test"):
        assert text in contributing, text
    readme = " ".join((ROOT / "signer" / "README.md").read_text().split())
    for text in ("scripts/build-signer.sh", "--dev", "devmodule", "ASCLEPIUS_DEV_SIGNER=1", "exit 2",
                 "docs/standards/cmvp-5581-go-cryptographic-module.md"):
        assert text in readme, text
    notice = (ROOT / "NOTICE").read_text()
    assert "Copyright 2009 The Go Authors" in notice and "signer/GO-LICENSE" in notice
    assert "National Institute of Standards and Technology" in notice
    assert "Redistribution and use in source and binary forms" in (ROOT / "signer" / "GO-LICENSE").read_text()
    assert "python/src/asclepius/_bin/" in (ROOT / ".gitignore").read_text().splitlines()


# --- the real program, where the pinned Go is on PATH ---------------------------------------------------
def _pinned_go() -> bool:
    go = shutil.which("go")
    if not go:
        return False
    version = subprocess.run([go, "version"], capture_output=True, text=True).stdout.split()
    return len(version) > 2 and version[2] == f"go{GO_VERSION}"


@pytest.fixture(scope="module")
def pinned_go():
    """The tests below build and run the real program. Without the pinned Go they skip. CI sets
    ASCLEPIUS_REQUIRE_GO=1 in the coverage job: there an absent Go fails them, it does not skip."""
    if _pinned_go():
        return
    if os.environ.get("ASCLEPIUS_REQUIRE_GO") == "1":
        pytest.fail(f"ASCLEPIUS_REQUIRE_GO=1 and go{GO_VERSION} is not on PATH")
    pytest.skip(f"go{GO_VERSION} is not on PATH")


needs_go = pytest.mark.usefixtures("pinned_go")


@pytest.fixture(scope="module")
def dev_program(pinned_go, tmp_path_factory):
    out = tmp_path_factory.mktemp("signer")
    result = subprocess.run(["sh", str(SCRIPTS / "build-signer.sh"), "--dev", str(out)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    return out / "asclepius-signer"


def test_an_absent_go_fails_where_ci_requires_it(tmp_path):
    """The rule of the fixture above, run for real: a copy of one test in a new pytest process."""
    environ = {**os.environ, "PATH": str(tmp_path), "ASCLEPIUS_REQUIRE_GO": "1"}
    args = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--no-cov", str(Path(__file__)),
            "-k", "test_check_signer_passes_the_real_program"]
    required = subprocess.run(args, capture_output=True, text=True, env=environ, cwd=tmp_path)
    assert required.returncode == 1 and "ASCLEPIUS_REQUIRE_GO=1" in required.stdout, required.stdout
    environ.pop("ASCLEPIUS_REQUIRE_GO")
    optional = subprocess.run(args, capture_output=True, text=True, env=environ, cwd=tmp_path)
    assert optional.returncode == 0 and "1 skipped" in optional.stdout, optional.stdout


def test_the_coverage_job_has_the_pinned_go_and_requires_it():
    job = _ci()["quality"]
    assert job["name"] == "lint + types + coverage"
    assert job["env"]["ASCLEPIUS_REQUIRE_GO"] == "1" and job["env"]["GOTOOLCHAIN"] == "local"
    runs = [s.get("run", "") for s in job["steps"]]
    install = next(i for i, r in enumerate(runs) if "scripts/install-go.sh" in r)
    assert install < next(i for i, r in enumerate(runs) if "pytest" in r)


@needs_go
def test_the_real_development_program_is_not_a_release_program(dev_program):
    info = json.loads(subprocess.run([str(dev_program), "info"], capture_output=True, text=True, check=True).stdout)
    assert info["release"] is False and info["certificate"] is None and info["ready"] is True
    digest, name = (dev_program.parent / "SIGNER.sha256").read_text().split()
    assert name == "asclepius-signer" and digest == hashlib.sha256(dev_program.read_bytes()).hexdigest()


@needs_go
def test_the_real_release_build_names_the_certificate_and_is_reproducible(tmp_path):
    """The pinned Go holds the certified source archive. Two builds from empty caches give the same
    file, and the program reports the certified build and the certificate."""
    for name in ("a", "b"):
        result = subprocess.run(["sh", str(SCRIPTS / "build-signer.sh"), str(tmp_path / name)],
                                capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
    first, second = tmp_path / "a" / "asclepius-signer", tmp_path / "b" / "asclepius-signer"
    assert first.read_bytes() == second.read_bytes()
    info = json.loads(subprocess.run([str(first), "info"], capture_output=True, text=True, check=True).stdout)
    assert info["release"] is True and info["certificate"] == "CMVP #5581" and info["ready"] is True
    assert info["module_build"] == CERTIFIED_LINE and info["go_version"] == f"go{GO_VERSION}"
    assert (tmp_path / "a" / "SIGNER.sha256").read_text() == (tmp_path / "b" / "SIGNER.sha256").read_text()
    # and it is the file of the reference list, for the platform of this machine
    import platform as host

    machine = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[host.machine().lower()]
    name = f"asclepius-signer-{sys.platform}-{machine}"
    references = dict(reversed(ln.split()) for ln in (ROOT / "signer" / "release-sha256.txt").read_text().splitlines()
                      if ln.strip() and not ln.startswith("#"))
    assert hashlib.sha256(first.read_bytes()).hexdigest() == references[name]


def test_the_reference_digests_name_the_three_platforms():
    lines = [ln.split() for ln in (ROOT / "signer" / "release-sha256.txt").read_text().splitlines()
             if ln.strip() and not ln.startswith("#")]
    assert sorted(name for _, name in lines) == sorted(f"asclepius-signer-{p}" for p in PLATFORMS.values())
    assert all(re.fullmatch(r"[0-9a-f]{64}", digest) for digest, _ in lines)
    quality = _ci()["quality"]
    e2e = next(s for s in quality["steps"] if s.get("name") == "the single-file binary, end to end")
    assert e2e["env"]["ASCLEPIUS_E2E"] == "1" and "tests/test_binary.py" in e2e["run"]


def test_the_pinned_go_is_a_release_that_holds_the_certified_archive():
    """The record of the certificate names the Go release, and the checksum file states the digest
    of the archive inside each download."""
    checksums = (ROOT / "signer" / "go-checksums.txt").read_text()
    assert CERTIFIED_ARCHIVE in checksums and CERTIFIED_DIGEST in checksums
    record = " ".join((ROOT / "docs" / "standards" / "cmvp-5581-go-cryptographic-module.md").read_text().split())
    assert f"Go {GO_VERSION}" in record and "holds the certified archive" in record


@needs_go
def test_check_signer_passes_the_real_program(dev_program):
    result = subprocess.run(["sh", str(SCRIPTS / "check-signer.sh"), str(dev_program)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


@needs_go
def test_check_signer_fails_a_program_that_works_with_fips_mode_off(dev_program, tmp_path):
    wrapper = tmp_path / "asclepius-signer"
    wrapper.write_text(f'#!/bin/sh\nunset GODEBUG\nexec "{dev_program}" "$@"\n')
    wrapper.chmod(0o755)
    result = subprocess.run(["sh", str(SCRIPTS / "check-signer.sh"), str(wrapper)], capture_output=True, text=True)
    assert result.returncode == 1 and "FIPS 140-3 mode off" in result.stderr


def test_check_signer_fails_a_program_that_is_not_ready(tmp_path):
    program = tmp_path / "asclepius-signer"
    program.write_text(f"#!/bin/sh\ncat <<'EOF'\n{_info(ready=False, reason='FIPS 140-3 mode is off')}\nEOF\n")
    program.chmod(0o755)
    result = subprocess.run(["sh", str(SCRIPTS / "check-signer.sh"), str(program)], capture_output=True, text=True)
    assert result.returncode == 1 and result.stderr.startswith("check-signer: ") and "ready" in result.stderr
