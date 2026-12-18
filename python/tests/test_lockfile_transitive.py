"""A crypto library that comes in through another library: read from the lock file, listed as
`transitive` in the inventory and the CBOM, and kept out of the migration plan's worklist.

`cryptography` comes in through `paramiko`; `node-forge` through a build tool. The manifest names only
the direct dependency, so without the lock file the CBOM is not a complete bill of materials. A lock
entry is transitive when no manifest in the same folder declares it.
"""
import json

import pytest

from asclepius import cli, engine, migrate, ownreports, packs, report

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))

POETRY = '''[[package]]
name = "paramiko"
version = "3.4.0"

[[package]]
name = "cryptography"
version = "44.0.0"
'''
UV = '''version = 1

[[package]]
name = "PyJWT"
version = "2.9.0"
source = { registry = "https://pypi.org/simple" }
'''
CARGO = '''[[package]]
name = "rsa"
version = "0.9.6"

[[package]]
name = "serde"
version = "1.0.0"
'''
GOSUM = """github.com/golang-jwt/jwt/v5 v5.2.1 h1:abc=
github.com/golang-jwt/jwt/v5 v5.2.1/go.mod h1:def=
golang.org/x/text v0.14.0 h1:ghi=
"""
NPM_V3 = {"lockfileVersion": 3, "packages": {
    "": {"name": "app"},
    "node_modules/express": {"version": "4.0.0"},
    "node_modules/webpack/node_modules/node-forge": {"version": "1.3.1"},
    "node_modules/@noble/curves": {"version": "1.4.0"},
}}
NPM_V1 = {"lockfileVersion": 1, "dependencies": {
    "express": {"version": "4.0.0", "dependencies": {"jsonwebtoken": {"version": "9.0.0"}}},
}}


def _deps(tmp_path):
    return {(f.detail.split(" (")[0], f.location.rsplit("/", 1)[-1]): f
            for f in engine.scan_dependency_crypto(PACK, [str(tmp_path)])}


@pytest.mark.parametrize(("name", "text", "want"), [
    ("poetry.lock", POETRY, "cryptography"),
    ("uv.lock", UV, "pyjwt"),
    ("Cargo.lock", CARGO, "rsa"),
    ("go.sum", GOSUM, "golang-jwt"),
    ("package-lock.json", json.dumps(NPM_V3), "node-forge"),
    ("package-lock.json", json.dumps(NPM_V1), "jsonwebtoken"),
])
def test_each_lock_format_gives_a_transitive_finding(tmp_path, name, text, want):
    (tmp_path / name).write_text(text)
    found = [f for f in engine.scan_dependency_crypto(PACK, [str(tmp_path)]) if f.location.endswith(name)]
    hit = [f for f in found if want in f.detail.lower()]
    assert hit and all(f.transitive for f in found)
    assert f"transitive: in {name}, not declared in a manifest of this folder" in hit[0].detail
    assert hit[0].category == "quantum-dependency"


def test_a_library_that_the_manifest_declares_is_not_transitive(tmp_path):
    (tmp_path / "requirements.txt").write_text("cryptography==44.0.0\nparamiko\n")
    (tmp_path / "poetry.lock").write_text(POETRY)
    deps = _deps(tmp_path)
    assert not deps[("cryptography", "requirements.txt")].transitive
    assert ("cryptography", "poetry.lock") not in deps          # declared: the manifest finding says it
    assert deps[("paramiko", "requirements.txt")]


def test_a_manifest_in_another_folder_does_not_make_it_direct(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (tmp_path / "a" / "requirements.txt").write_text("cryptography\n")
    (tmp_path / "b" / "poetry.lock").write_text(POETRY)
    assert _deps(tmp_path)[("cryptography", "poetry.lock")].transitive


def test_broken_or_hostile_lock_files_give_nothing_and_never_crash(tmp_path):
    (tmp_path / "package-lock.json").write_text("{not json")
    (tmp_path / "x").mkdir()
    (tmp_path / "x" / "package-lock.json").write_text("[" * 100_000 + "]" * 100_000)
    (tmp_path / "y").mkdir()
    (tmp_path / "y" / "package-lock.json").write_text(json.dumps({"packages": [1, 2], "dependencies": "x"}))
    (tmp_path / "w").mkdir()
    (tmp_path / "w" / "package-lock.json").write_text("[1, 2]")
    (tmp_path / "v").mkdir()
    (tmp_path / "v" / "Cargo.lock").write_text("[[package]]\nversion = \"1\"\n[metadata]\nname = \"rsa\"\n")
    assert engine.scan_dependency_crypto(PACK, [str(tmp_path)]) == []


def test_a_lock_entry_is_named_by_its_key_whatever_its_value(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps(
        {"packages": {"node_modules/node-rsa": "1.0", "7": {}}, "dependencies": {"elliptic": "6.0"}}))
    names = {f.detail.split(" (")[0] for f in engine.scan_dependency_crypto(PACK, [str(tmp_path)])}
    assert names == {"node-rsa", "elliptic"}


def test_the_result_and_the_cbom_mark_a_transitive_library(tmp_path, capsys):
    (tmp_path / "poetry.lock").write_text(POETRY)
    cli.main(["pq-scan", str(tmp_path), "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    [crypto] = [f for f in out["findings"] if f["detail"].startswith("cryptography")]
    assert crypto["transitive"] is True
    ctx = ownreports.Context(ownreports._bundled_context().known_details, ownreports._bundled_context().rules,
                             root=str(tmp_path.resolve()))
    assert ownreports.report_kind(out, ctx) == "result"
    bom = json.loads(report.format_cbom(cli._pq_findings(PACK, str(tmp_path))))
    [lib] = [c for c in bom["components"] if c["name"] == "cryptography"]
    props = {p["name"]: p["value"] for p in lib["properties"]}
    assert props["asclepius:source"] == "lock-file" and props["asclepius:transitive"] == "true"
    assert ownreports.report_kind(bom, ctx) == "cbom"


def test_a_direct_and_a_transitive_use_are_two_cbom_components(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "requirements.txt").write_text("cryptography\n")
    (tmp_path / "poetry.lock").write_text(POETRY)
    bom = json.loads(report.format_cbom(cli._pq_findings(PACK, str(tmp_path))))
    libs = [c for c in bom["components"] if c["name"] == "cryptography"]
    sources = sorted(next(p["value"] for p in c["properties"] if p["name"] == "asclepius:source") for c in libs)
    assert sources == ["dependency-manifest", "lock-file"]


def test_a_transitive_library_stays_out_of_the_plan_worklist(tmp_path):
    (tmp_path / "requirements.txt").write_text("pyjwt\n")
    (tmp_path / "poetry.lock").write_text(POETRY)
    data = migrate.plan_data(str(tmp_path), "0", cli._pq_findings(PACK, str(tmp_path)))
    named = " ".join(d["detail"] for d in data["dependencies"])
    assert "pyjwt" in named.lower() and "cryptography" not in named


def test_a_transitive_flag_on_a_direct_finding_is_not_own_output(tmp_path, capsys):
    (tmp_path / "requirements.txt").write_text("cryptography\n")
    cli.main(["pq-scan", str(tmp_path), "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    out["findings"][0]["transitive"] = "yes"
    ctx = ownreports.Context(ownreports._bundled_context().known_details, ownreports._bundled_context().rules,
                             root=str(tmp_path.resolve()))
    assert ownreports.report_kind(out, ctx) is None


def test_a_lock_file_that_is_a_link_is_not_read(tmp_path):
    real = tmp_path / "real.lock"
    real.write_text(POETRY)
    (tmp_path / "poetry.lock").symlink_to(real)
    assert engine._toml_lock_names(str(tmp_path / "poetry.lock")) == []


def test_the_names_of_a_lock_file_are_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(engine, "_MAX_MANIFEST_NAMES", 1)
    (tmp_path / "poetry.lock").write_text(POETRY)
    assert engine._toml_lock_names(str(tmp_path / "poetry.lock")) == ["paramiko"]
