"""Dependency-crypto mapping — flag deps that bring quantum-vulnerable crypto (Phase B)."""

import json

from asclepius import cli, engine, packs


def _pack():
    return packs.load_pack(packs.resolve_pack("pq-readiness"))


def test_pack_loads_crypto_dependencies():
    deps = {d.name for d in _pack().crypto_dependencies}
    assert {"cryptography", "paramiko", "elliptic", "jsonwebtoken"} <= deps


def test_requirements_deps_flagged(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "cryptography==42.0.0\nrequests>=2\n# a comment\nparamiko\n-r other.txt\n")
    findings = engine.scan_dependency_crypto(_pack(), [str(tmp_path)])
    names = {f.detail.split(" ")[0] for f in findings}
    assert "cryptography" in names and "paramiko" in names
    assert "requests" not in " ".join(f.detail for f in findings)  # non-crypto dep ignored
    assert all(f.category == "quantum-dependency" and f.severity == "info" and f.ecosystem == "pypi"
               for f in findings)
    assert any("RSA" in f.detail for f in findings)


def test_package_json_deps_flagged(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"elliptic": "^6", "left-pad": "1.0.0"},
        "devDependencies": {"jsonwebtoken": "^9"},
    }))
    findings = engine.scan_dependency_crypto(_pack(), [str(tmp_path)])
    names = {f.detail.split(" ")[0] for f in findings}
    assert "elliptic" in names and "jsonwebtoken" in names and "left-pad" not in names
    assert all(f.ecosystem == "npm" for f in findings)


def test_pypi_name_normalisation_case_and_separators(tmp_path):
    (tmp_path / "requirements.txt").write_text("PyJWT==2.8.0\n")
    findings = engine.scan_dependency_crypto(_pack(), [str(tmp_path)])
    assert any("pyjwt" in f.detail.lower() for f in findings)  # PEP 503 normalised match


def test_skips_vendored_dirs(tmp_path):
    nm = tmp_path / "node_modules" / "x"
    nm.mkdir(parents=True)
    (nm / "package.json").write_text(json.dumps({"dependencies": {"elliptic": "^6"}}))
    assert engine.scan_dependency_crypto(_pack(), [str(tmp_path)]) == []


def test_no_deps_no_findings(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests\nflask\n")
    assert engine.scan_dependency_crypto(_pack(), [str(tmp_path)]) == []


def test_malformed_package_json_does_not_crash(tmp_path):
    (tmp_path / "package.json").write_text("{ not json")
    assert engine.scan_dependency_crypto(_pack(), [str(tmp_path)]) == []


def test_manifest_name_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(engine, "_MAX_MANIFEST_NAMES", 1)
    (tmp_path / "requirements.txt").write_text("requests\ncryptography\nparamiko\n")
    # only the first name is parsed (a non-crypto one) -> bounded, no crash
    assert engine.scan_dependency_crypto(_pack(), [str(tmp_path)]) == []


def test_validate_requires_name():
    errs = packs.validate_data({"id": "t", "name": "t", "crypto_dependencies": [{"ecosystem": "pypi"}]})
    assert any("crypto_dependencies" in e for e in errs)


def test_cli_pq_scan_includes_deps_nonblocking(tmp_path, capsys):
    (tmp_path / "requirements.txt").write_text("cryptography==42.0.0\n")
    assert cli.main(["pq-scan", str(tmp_path)]) == 0          # dep findings are info → advisory
    out = capsys.readouterr().out
    assert "dep-crypto" in out and "cryptography" in out
    # even gating mode doesn't fail on an info-level dependency finding
    assert cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable"]) == 0


def test_cross_ecosystem_isolation(tmp_path):
    # an npm-only lib named in a requirements.txt (and vice-versa) must NOT match
    (tmp_path / "requirements.txt").write_text("elliptic==6.0.0\n")       # elliptic is npm-only
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"cryptography": "1"}}))  # pypi-only
    assert engine.scan_dependency_crypto(_pack(), [str(tmp_path)]) == []


def test_requirement_line_variants_extract_right_name(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "paramiko[gssapi]==3.4\ncryptography>=42,<43\npyjwt ; python_version>='3.8'\n"
        "cryptography @ https://example.invalid/cryptography.whl\n")
    names = {f.detail.split(" ")[0] for f in engine.scan_dependency_crypto(_pack(), [str(tmp_path)])}
    assert {"paramiko", "cryptography", "pyjwt"} <= names


def test_dev_requirements_filename_is_scanned(tmp_path):
    (tmp_path / "dev-requirements.txt").write_text("paramiko\n")
    (tmp_path / "requirements.in").write_text("cryptography\n")
    names = {f.detail.split(" ")[0] for f in engine.scan_dependency_crypto(_pack(), [str(tmp_path)])}
    assert {"paramiko", "cryptography"} <= names


def test_dedup_across_dep_sections_and_lines(tmp_path):
    nm = tmp_path / "pkg"
    nm.mkdir()
    (nm / "package.json").write_text(json.dumps({
        "dependencies": {"elliptic": "^6"}, "devDependencies": {"elliptic": "^6"}}))
    req = tmp_path / "reqs"
    req.mkdir()
    (req / "requirements.txt").write_text("cryptography\ncryptography==1\n")
    npm = engine.scan_dependency_crypto(_pack(), [str(nm)])
    py = engine.scan_dependency_crypto(_pack(), [str(req)])
    assert len(npm) == 1 and len(py) == 1  # one finding per dep per manifest


def test_any_ecosystem_fallback_matches_both(tmp_path):
    pack = packs.Pack(id="t", name="t", crypto_dependencies=[
        packs.CryptoDependency(name="universal-crypto", ecosystem="", algorithms=("RSA",))])
    (tmp_path / "requirements.txt").write_text("universal-crypto\n")
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"universal-crypto": "1"}}))
    ecos = {f.ecosystem for f in engine.scan_dependency_crypto(pack, [str(tmp_path)])}
    assert ecos == {"pypi", "npm"}  # the "" ecosystem matches in both manifest types


def test_malformed_dependency_field_raises_packerror_not_crash(tmp_path):
    p = tmp_path / "bad.yaml"
    p.write_text('id: t\nname: T\ncrypto_dependencies:\n  - {name: x, algorithms: 123}\n')
    import pytest
    with pytest.raises(packs.PackError):
        packs.load_pack(p)


def test_clean_strips_cr_lf_tab():
    from asclepius.report import _clean
    out = _clean("evil\rspoof\ninject\tcol")
    assert "\r" not in out and "\n" not in out and "\t" not in out
