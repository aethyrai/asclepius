"""Fail-closed regressions from the review of 0.2.0 tasks 1-5.

Each test pins one way to get a false "clean" result or weak evidence.
"""
import json
import os
import stat

import pytest
from _web import web_source

from asclepius import cli, packs, signing, tui

pytest.importorskip("dilithium_py")

RSA = "key = rsa.generate_private_key(65537, 2048)\n"


@pytest.fixture
def home(tmp_path, monkeypatch):
    """No user or environment pack directory leaks into the test."""
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.delenv("ASCLEPIUS_PACKS_DIR", raising=False)
    monkeypatch.delenv("ASCLEPIUS_TRUST_KEY", raising=False)
    return h


def _tree(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text(RSA)
    return src


# --- 1. CWE-427: a file in the working directory must not replace the bundled pack ---------------
@pytest.mark.parametrize("planted", ["pq-readiness", "pq-readiness.yaml", "pq-readiness.yml"])
def test_a_planted_file_in_the_working_directory_is_not_the_pack(tmp_path, monkeypatch, home, planted, capsys):
    src = _tree(tmp_path)
    (src / planted).write_text("id: pq-readiness\nname: planted\n")
    monkeypatch.chdir(src)
    assert packs.resolve_pack("pq-readiness") == packs._data_dir() / "packs" / "pq-readiness.yaml"
    assert cli.main(["pq-scan", ".", "--fail-on-vulnerable"]) == 1
    assert "VULNERABLE" in capsys.readouterr().out


def test_a_packs_directory_in_the_working_directory_is_not_searched(tmp_path, monkeypatch, home):
    (tmp_path / "packs").mkdir()
    (tmp_path / "packs" / "mine.yaml").write_text("id: mine\nname: mine\n")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(packs.PackError):
        packs.resolve_pack("mine")


@pytest.mark.parametrize("arg", ["./custom.yaml", "custom.yaml", "sub/custom.yml"])
def test_an_explicit_path_still_loads_a_custom_pack(tmp_path, monkeypatch, home, arg):
    (tmp_path / "sub").mkdir()
    target = tmp_path / arg
    target.write_text("id: custom\nname: custom\n")
    monkeypatch.chdir(tmp_path)
    assert packs.resolve_pack(arg).resolve() == target.resolve()


def test_a_bare_name_that_is_a_file_gives_a_hint(tmp_path, monkeypatch, home):
    (tmp_path / "mypack").write_text("id: mypack\nname: mypack\n")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(packs.PackError, match=r"\./mypack"):
        packs.resolve_pack("mypack")


# --- 2. CWE-636: a pack with no rules must not produce a clean result ---------------------------
@pytest.mark.parametrize("cmd", ["pq-scan", "attest", "migrate"])
def test_a_pack_with_no_rules_exits_2(tmp_path, home, capsys, cmd):
    src = _tree(tmp_path)
    empty = tmp_path / "empty.yaml"
    empty.write_text("id: empty\nname: empty\n")
    extra = {"attest": ["--secret", "k.sec"], "migrate": ["-o", str(tmp_path / "out")]}.get(cmd, [])
    assert cli.main([cmd, str(src), "--pack", str(empty), *extra]) == 2
    assert "has no rules" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_validate_still_accepts_a_pack_with_no_rules(tmp_path, home):
    empty = tmp_path / "empty.yaml"
    empty.write_text("id: empty\nname: empty\n")
    assert cli.main(["validate", str(empty)]) == 0


# --- 3. a pack that is not the bundled one is always named --------------------------------------
def test_a_user_pack_that_shadows_the_bundled_pack_is_named(tmp_path, home, capsys):
    src = _tree(tmp_path)
    user = home / ".asclepius" / "packs"
    user.mkdir(parents=True)
    shadow = user / "pq-readiness.yaml"
    shadow.write_text("id: pq-readiness\nname: shadow\ncrypto_indicators:\n"
                      "  - {id: x, name: X, patterns: ['zzz-never']}\n")
    assert cli.main(["pq-scan", str(src), "--format", "json"]) == 0
    cap = capsys.readouterr()
    assert f"note: using rule pack {shadow}" in cap.err and "NOT the bundled pack" in cap.err
    assert packs.pack_sha256(shadow) in cap.err
    out = json.loads(cap.out)
    assert out["pack_file"] == str(shadow) and out["pack_sha256"] == "sha256:" + packs.pack_sha256(shadow)


def test_the_bundled_pack_gives_no_note_but_its_hash_is_in_the_json(tmp_path, home, capsys):
    assert cli.main(["pq-scan", str(_tree(tmp_path)), "--format", "json"]) == 0
    cap = capsys.readouterr()
    assert "using rule pack" not in cap.err
    bundled = packs._data_dir() / "packs" / "pq-readiness.yaml"
    assert json.loads(cap.out)["pack_sha256"] == "sha256:" + packs.pack_sha256(bundled)


def test_text_output_names_the_pack_hash(tmp_path, home, capsys):
    assert cli.main(["pq-scan", str(_tree(tmp_path))]) == 0
    bundled = packs._data_dir() / "packs" / "pq-readiness.yaml"
    assert f"rule pack: pq-readiness sha256:{packs.pack_sha256(bundled)[:16]}" in capsys.readouterr().out


# --- 4. CWE-732: the secret key is private and is never overwritten -----------------------------
def test_keygen_writes_the_secret_key_with_mode_0600(tmp_path, home):
    old = os.umask(0o022)
    try:
        assert cli.main(["keygen", "--secret-out", str(tmp_path / "k.sec"),
                         "--public-out", str(tmp_path / "k.pub")]) == 0
    finally:
        os.umask(old)
    assert stat.S_IMODE((tmp_path / "k.sec").stat().st_mode) == 0o600


@pytest.mark.parametrize("existing", ["k.sec", "k.pub"])
def test_keygen_refuses_to_overwrite_a_key_file(tmp_path, home, capsys, existing):
    (tmp_path / existing).write_bytes(b"OLD KEY")
    assert cli.main(["keygen", "--secret-out", str(tmp_path / "k.sec"),
                     "--public-out", str(tmp_path / "k.pub")]) == 2
    assert "already exists" in capsys.readouterr().err
    assert (tmp_path / existing).read_bytes() == b"OLD KEY"
    assert sorted(p.name for p in tmp_path.iterdir() if p.name.startswith("k.")) == [existing]


def test_keygen_to_a_missing_directory_exits_2(tmp_path, home):
    assert cli.main(["keygen", "--secret-out", str(tmp_path / "no" / "k.sec"),
                     "--public-out", str(tmp_path / "k.pub")]) == 2
    assert not (tmp_path / "k.pub").exists()


# --- 5. CWE-345: --public must be the key that verifies the signature ---------------------------
def _keypair(tmp_path, name):
    pk, sk = signing.keygen()
    (tmp_path / f"{name}.sec").write_bytes(sk)
    (tmp_path / f"{name}.pub").write_bytes(pk)
    return tmp_path / f"{name}.sec", tmp_path / f"{name}.pub"


def test_attest_rejects_a_public_key_that_does_not_match_the_secret(tmp_path, home, capsys):
    sec, _ = _keypair(tmp_path, "a")
    _, other_pub = _keypair(tmp_path, "b")
    out = tmp_path / "ev"
    out.mkdir()
    assert cli.main(["attest", str(_tree(tmp_path)), "--secret", str(sec), "--public", str(other_pub),
                     "-o", str(out / "attestation.json")]) == 2
    assert "does not match" in capsys.readouterr().err
    assert list(out.iterdir()) == []


def test_attest_accepts_the_matching_public_key(tmp_path, home):
    sec, pub = _keypair(tmp_path, "a")
    out = tmp_path / "ev"
    out.mkdir()
    att = out / "attestation.json"
    assert cli.main(["attest", str(_tree(tmp_path)), "--secret", str(sec), "--public", str(pub),
                     "-o", str(att)]) == 0
    assert cli.main(["verify", str(att), "--key", str(pub)]) == 0


# --- 7. evidence is written completely or not at all --------------------------------------------
def test_attest_leaves_nothing_when_one_output_path_is_a_directory(tmp_path, home, capsys):
    sec, _ = _keypair(tmp_path, "a")
    out = tmp_path / "ev"
    out.mkdir()
    (out / "attestation.json.sig").mkdir()
    assert cli.main(["attest", str(_tree(tmp_path)), "--secret", str(sec),
                     "-o", str(out / "attestation.json")]) == 2
    assert sorted(p.name for p in out.iterdir()) == ["attestation.json.sig"]


def test_attest_leaves_nothing_when_a_write_fails(tmp_path, home, monkeypatch):
    sec, _ = _keypair(tmp_path, "a")
    out = tmp_path / "ev"
    out.mkdir()
    real = os.replace
    calls = []

    def flaky(a, b):
        calls.append(b)
        if len(calls) == 2:
            raise OSError("disk full")
        return real(a, b)

    monkeypatch.setattr(os, "replace", flaky)
    assert cli.main(["attest", str(_tree(tmp_path)), "--secret", str(sec),
                     "-o", str(out / "attestation.json")]) == 2
    assert list(out.iterdir()) == []


# --- 8. a failed repository scan in the estate view is never shown as clean ---------------------
def test_scan_estate_marks_a_failed_repo(tmp_path, monkeypatch, home):
    for name in ("alpha", "beta"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "pyproject.toml").write_text("[project]\nname='x'\n")
        (tmp_path / name / "a.py").write_text(RSA)
    pack = cli._load("pq-readiness")
    real = cli._scan_result_json

    def flaky(p, path):
        if path.endswith("alpha"):
            raise RuntimeError("boom")
        return real(p, path)

    monkeypatch.setattr(cli, "_scan_result_json", flaky)
    res = cli._scan_estate(pack, str(tmp_path))
    assert res[0][0] == "alpha" and res[0][2] is None
    model = tui.build_estate_model(res)
    failed = {r["repo_name"]: r["scan_failed"] for r in model["repos"]}
    assert failed == {"alpha": True, "beta": False}
    assert model["repos_failed"] == 1
    assert model["repos"][0]["repo_name"] == "alpha"       # a failed scan sorts first: it is unknown


# --- gaps -----------------------------------------------------------------------------------------
def test_help_does_not_claim_that_packs_are_signed(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    out = capsys.readouterr().out
    assert "Packs and attestations are signed" not in out
    assert "The bundled rule pack is not signed" in out


def test_verify_of_a_missing_file_does_not_call_it_a_pack(tmp_path, home, capsys):
    _, pub = _keypair(tmp_path, "a")
    assert cli.main(["verify", str(tmp_path / "missing.json"), "--key", str(pub)]) == 2
    assert "file not found" in capsys.readouterr().err


def test_dashboard_build_scans_the_tree_once(tmp_path, home, monkeypatch):
    sec, pub = _keypair(tmp_path, "a")
    calls = []
    real = cli._pq_scan

    def counting(*a, **k):
        calls.append(a)
        return real(*a, **k)

    monkeypatch.setattr(cli, "_pq_scan", counting)
    out = tmp_path / "site"
    assert cli.main(["dashboard", str(_tree(tmp_path)), "--build", str(out), "--no-open",
                     "--secret", str(sec), "--public", str(pub)]) == 0
    assert len(calls) == 1
    res = json.loads((out / "results.json").read_text())
    att = json.loads((out / "attestation.json").read_text())
    assert len(res["findings"]) == len(att["findings"]) == 1


def test_migrate_uses_the_common_scan_directory_check(tmp_path, home, capsys):
    assert cli.main(["migrate", str(tmp_path / "nope"), "-o", str(tmp_path / "out")]) == 2
    assert "scan path does not exist" in capsys.readouterr().err


def test_dashboard_and_tui_show_the_hashes_and_the_excluded_classes():
    from pathlib import Path

    js = web_source()
    for label in ("Rule pack SHA-256", "CBOM SHA-256", "Not covered"):
        assert label in js
    src = Path(tui.__file__).read_text()
    for label in ("rule pack sha256", "cbom sha256", "not covered"):
        assert label in src


def test_keygen_removes_the_secret_key_when_the_public_key_cannot_be_written(tmp_path, home, monkeypatch):
    real = cli._create_exclusive

    def flaky(path, data, mode):
        if path.name == "k.pub":
            raise OSError("disk full")
        return real(path, data, mode)

    monkeypatch.setattr(cli, "_create_exclusive", flaky)
    assert cli.main(["keygen", "--secret-out", str(tmp_path / "k.sec"),
                     "--public-out", str(tmp_path / "k.pub")]) == 2
    assert not (tmp_path / "k.sec").exists()


def test_write_all_cleanup_survives_a_file_that_is_already_gone(tmp_path, monkeypatch):
    real = os.replace

    def flaky(a, b):
        real(a, b)
        os.unlink(b)                       # the placed file vanishes, then the next step fails
        raise OSError("boom")

    monkeypatch.setattr(os, "replace", flaky)
    with pytest.raises(OSError, match="boom"):
        cli._write_all([(tmp_path / "a", b"1"), (tmp_path / "b", b"2")])
    assert list(tmp_path.iterdir()) == []


def test_an_unexpected_oserror_in_a_command_is_exit_2_not_a_traceback(monkeypatch, capsys):
    def boom(_args):
        raise PermissionError(13, "Permission denied", "/root/x")

    monkeypatch.setattr(cli, "cmd_list_packs", boom)
    assert cli.main(["list-packs"]) == 2
    assert "Permission denied: /root/x" in capsys.readouterr().err


def test_write_all_refuses_a_directory_target_and_leaves_nothing(tmp_path):
    (tmp_path / "b").mkdir()
    with pytest.raises(IsADirectoryError):
        cli._write_all([(tmp_path / "a", b"1"), (tmp_path / "b", b"2")])
    assert sorted(p.name for p in tmp_path.iterdir()) == ["b"]
