"""The product does post-quantum readiness only: the supply-chain scanner is gone."""

import json

import pytest

from asclepius import cli, packs


@pytest.mark.parametrize("cmd", ["scan", "compile", "import", "update"])
def test_removed_commands_are_gone(cmd, capsys):
    # A dummy positional argument: a command that still exists would accept it and not exit at parse time.
    with pytest.raises(SystemExit) as e:
        cli.main([cmd, "x"])
    assert e.value.code == 2
    assert f"invalid choice: '{cmd}'" in capsys.readouterr().err
    subcommands = next(a for a in cli.build_parser()._actions if a.dest == "command").choices
    assert cmd not in subcommands


def test_only_the_pq_pack_ships(tmp_path, monkeypatch):
    # Isolate every non-bundled pack dir, so a developer's old packs cannot change the result.
    monkeypatch.delenv("ASCLEPIUS_PACKS_DIR", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    assert [p.name for p in packs.list_builtin_packs()] == ["pq-readiness.yaml"]


def test_no_bash_core_in_package():
    assert not (packs._data_dir() / "asc.sh").exists()


@pytest.mark.parametrize("field,value", [
    ("packages", {"npm": [{"name": "a"}]}), ("file_markers", ["/tmp/x"]),  # noqa: S108
    ("suspicious_files", [{"path_glob": "x"}]), ("pth_indicators", {}),
    ("persistence", {}), ("path_name_globs", ["x"]), ("runtime_indicators", ["x"]),
])
def test_schema_rejects_attack_pack_fields(field, value):
    assert packs.validate_data({"id": "x", "name": "x", field: value})


def test_old_attack_pack_id_exits_2(capsys):
    assert cli.main(["pq-scan", ".", "--pack", "old-attack-pack"]) == 2
    assert "old-attack-pack" in capsys.readouterr().err


def test_stale_attack_pack_in_user_dir_does_not_crash(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    d = tmp_path / ".asclepius" / "packs"
    d.mkdir(parents=True)
    (d / "old.yaml").write_text("id: old\nname: old\npackages:\n  npm:\n    - name: a\n")
    assert cli.main(["list-packs"]) == 0
    assert cli.main(["pq-scan", str(tmp_path)]) == 0


def test_rollup_skips_a_0_1_0_supply_chain_result(tmp_path, capsys):
    (tmp_path / "old.json").write_text(json.dumps(
        {"tool": "asclepius", "version": "0.1.0", "pack": {"id": "old-attack-pack"},
         "targets_scanned": ["host"], "findings": []}))
    assert cli.main(["rollup", str(tmp_path)]) == 2   # no usable result remains: a setup failure
    assert "old-attack-pack" in capsys.readouterr().err
