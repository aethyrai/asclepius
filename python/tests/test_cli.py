"""Drive the CLI entrypoint (main dispatch, every subcommand, exit codes, formats)."""


import pytest

from asclepius import cli

PACK = 'id: t\nname: T\ncrypto_indicators:\n  - {id: rsa, name: RSA, patterns: ["rsa"]}\n'


def _pack_file(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text(PACK)
    return p


def test_main_requires_subcommand():
    with pytest.raises(SystemExit):
        cli.main([])


def test_version(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    assert "asc" in capsys.readouterr().out


def test_validate_ok_bad_missing(tmp_path):
    ok = _pack_file(tmp_path)
    assert cli.main(["validate", str(ok)]) == 0
    bad = tmp_path / "bad.yaml"
    bad.write_text("name: no id\n")
    assert cli.main(["validate", str(bad)]) == 1
    attack = tmp_path / "attack.yaml"
    attack.write_text("id: old\nname: old\npackages:\n  npm:\n    - name: a\n")
    assert cli.main(["validate", str(attack)]) == 1   # a 0.1.0 attack pack is not a valid pack
    assert cli.main(["validate", str(tmp_path / "missing.yaml")]) == 2


def test_list_packs(capsys):
    assert cli.main(["list-packs"]) == 0
    assert "pq-readiness" in capsys.readouterr().out


def test_main_module_importable():
    import asclepius.__main__  # noqa: F401  (covers the module entrypoint import)
