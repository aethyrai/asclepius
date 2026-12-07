"""Coverage for pack resolution and validation fallbacks (packs.py)."""

from __future__ import annotations

import builtins
import json
import sys
from pathlib import Path

import pytest

from asclepius import packs


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path):
    monkeypatch.delenv("ASCLEPIUS_PACKS_DIR", raising=False)
    monkeypatch.delenv("ASCLEPIUS_SCHEMA", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    yield
    packs.set_bundled_data_dir(None)


def _valid() -> dict:
    return {"id": "t", "name": "T", "crypto_indicators": [{"id": "rsa", "name": "RSA", "patterns": ["rsa"]}]}


# --- pack dirs -------------------------------------------------------------------
def test_env_packs_dir_is_first_and_deduplicated(monkeypatch, tmp_path):
    env = tmp_path / "envpacks"
    env.mkdir()
    (env / "pq-readiness.yaml").write_text("id: pq-readiness\nname: Shadow\n")
    monkeypatch.setenv("ASCLEPIUS_PACKS_DIR", str(env))
    monkeypatch.chdir(tmp_path)
    dirs = packs.builtin_packs_dirs()
    assert dirs[0] == env
    assert len({d.resolve() for d in dirs}) == len(dirs)
    # env pack shadows the bundled pack of the same id (first dir wins)
    found = {p.stem: p for p in packs.list_builtin_packs()}
    assert found["pq-readiness"] == env / "pq-readiness.yaml"


def test_env_packs_dir_missing_is_ignored(monkeypatch, tmp_path):
    monkeypatch.setenv("ASCLEPIUS_PACKS_DIR", str(tmp_path / "nope"))
    monkeypatch.chdir(tmp_path)
    assert tmp_path / "nope" not in packs.builtin_packs_dirs()


# --- schema resolution ----------------------------------------------------------
def test_schema_env_override(monkeypatch, tmp_path):
    s = tmp_path / "s.json"
    s.write_text("{}")
    monkeypatch.setenv("ASCLEPIUS_SCHEMA", str(s))
    assert packs.find_schema_path() == s


def test_schema_env_pointing_nowhere_falls_back_to_bundled(monkeypatch, tmp_path):
    monkeypatch.setenv("ASCLEPIUS_SCHEMA", str(tmp_path / "missing.json"))
    p = packs.find_schema_path()
    assert p is not None and p.name == "pack.schema.json" and p.is_file()


def test_schema_none_when_not_bundled(tmp_path):
    packs.set_bundled_data_dir(tmp_path)          # empty data dir: no schema
    assert packs.find_schema_path() is None


# --- validate_data fallbacks -----------------------------------------------------
def test_validate_without_schema_uses_structural_only(tmp_path):
    packs.set_bundled_data_dir(tmp_path)
    assert packs.validate_data(_valid()) == []
    # an unknown top-level key is only caught by the (absent) jsonschema
    assert packs.validate_data({**_valid(), "bogus": 1}) == []
    # structural errors still reported without a schema
    assert packs.validate_data({"id": "BAD ID", "name": "x"})


def test_validate_without_jsonschema_installed(monkeypatch):
    monkeypatch.setitem(sys.modules, "jsonschema", None)   # import -> ImportError
    assert packs.validate_data({**_valid(), "bogus": 1}) == []


def test_validate_jsonschema_import_error_via_import_hook(monkeypatch):
    real = builtins.__import__

    def fake(name, *a, **k):
        if name == "jsonschema":
            raise ImportError("no jsonschema")
        return real(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", fake)
    assert packs.validate_data(_valid()) == []


def test_validate_reports_schema_errors_with_location():
    pytest.importorskip("jsonschema")
    errs = packs.validate_data({**_valid(), "bogus": 1})
    assert errs and any(e.startswith("<root>:") and "bogus" in e for e in errs)
    errs = packs.validate_data({"id": "t", "name": "T",
                                "crypto_indicators": [{"id": "a", "name": "A", "patterns": ["a"], "zzz": 1}]})
    assert any(e.startswith("crypto_indicators/0:") for e in errs), errs


def test_validate_schema_errors_sorted_by_path(tmp_path, monkeypatch):
    pytest.importorskip("jsonschema")
    schema = {"type": "object", "properties": {"id": {"type": "string", "maxLength": 1},
                                               "name": {"type": "string", "maxLength": 1}}}
    s = tmp_path / "s.json"
    s.write_text(json.dumps(schema))
    monkeypatch.setenv("ASCLEPIUS_SCHEMA", str(s))
    errs = packs.validate_data({"name": "NN", "id": "ii"})
    assert [e.split(":")[0] for e in errs] == ["id", "name"]


# --- structural checks ------------------------------------------------------------
@pytest.mark.parametrize("refs", ["https://example.com", [1], ["ok", None]])
def test_references_must_be_a_list_of_strings(refs):
    assert "'references' must be a list of strings" in packs.validate_data({**_valid(), "references": refs})


def test_attack_pack_fields_are_rejected_without_a_schema(tmp_path):
    packs.set_bundled_data_dir(tmp_path)          # no schema: the structural check alone must reject
    errs = packs.validate_data({**_valid(), "packages": {}, "persistence": {}})
    assert errs == ["'packages' is a supply-chain field (not supported since 0.2.0)",
                    "'persistence' is a supply-chain field (not supported since 0.2.0)"]


def test_stale_attack_pack_raises_packerror(tmp_path):
    p = tmp_path / "old.yaml"
    p.write_text("id: old\nname: old\nfile_markers: [/tmp/x]\n")
    with pytest.raises(packs.PackError, match="supply-chain field"):
        packs.load_pack(p)


# --- crypto_dependencies structural checks --------------------------------------
def test_crypto_dependencies_must_be_list():
    assert "'crypto_dependencies' must be a list" in packs.validate_data({**_valid(), "crypto_dependencies": {}})


def test_crypto_dependencies_field_types():
    errs = packs.validate_data({**_valid(), "crypto_dependencies": [
        {"name": "x", "ecosystem": 456},
        {"name": "y", "note": ["n"]},
        {"name": "z", "algorithms": 123},
        {"note": "no name"},
    ]})
    assert "crypto_dependencies[0] 'ecosystem' must be a string" in errs
    assert "crypto_dependencies[1] 'note' must be a string" in errs
    assert "crypto_dependencies[2] 'algorithms' must be a list of strings" in errs
    assert "crypto_dependencies[3] needs a 'name'" in errs


def test_hostile_crypto_dep_types_raise_packerror_not_crash(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text("id: t\nname: T\ncrypto_dependencies:\n  - {name: x, ecosystem: 456, note: [1]}\n")
    with pytest.raises(packs.PackError):
        packs.load_pack(p)


# --- OSV import: defence-in-depth against non-dict records ------------------------
def test_data_dir_override_roundtrip(tmp_path):
    packs.set_bundled_data_dir(tmp_path)
    assert packs._data_dir() == tmp_path
    packs.set_bundled_data_dir(None)
    assert packs._data_dir() == Path(packs.__file__).resolve().parent / "data"


# --- crypto_indicators structural checks (no jsonschema: from_dict must never raise KeyError) ------
@pytest.mark.parametrize("item", [
    {"id": "a", "patterns": ["x"]},                                   # no name
    {"name": "A", "patterns": ["x"]},                                 # no id
    {"id": "a", "name": "A"},                                         # no patterns
    {"id": 1, "name": "A", "patterns": ["x"]},                        # non-str id
    {"id": "a", "name": "A", "patterns": "x"},                        # patterns str (would shred)
    {"id": "a", "name": "A", "patterns": [1]},                        # non-str pattern
    {"id": "a", "name": "A", "patterns": ["x"], "status": "bogus"},
    {"id": "a", "name": "A", "patterns": ["x"], "advice": ["x"]},
    {"id": "a", "name": "A", "patterns": ["x"], "file_globs": "*.py"},
    "not-a-mapping",
])
def test_hostile_crypto_indicator_is_a_structural_error(tmp_path, item):
    packs.set_bundled_data_dir(tmp_path)          # no schema: the structural check alone must reject
    errs = packs.validate_data({"id": "t", "name": "T", "crypto_indicators": [item]})
    assert errs and all(e.startswith("crypto_indicators[0]") for e in errs)
    with pytest.raises(packs.PackError):
        packs.from_dict({"id": "t", "name": "T", "crypto_indicators": [item]})


def test_crypto_dependency_with_non_string_name_is_rejected():
    errs = packs.validate_data({**_valid(), "crypto_dependencies": [{"name": 5}]})
    assert "crypto_dependencies[0] needs a 'name'" in errs


def test_indicator_without_name_exits_2_through_the_cli_without_jsonschema(tmp_path, monkeypatch, capsys):
    from asclepius import cli

    monkeypatch.setitem(sys.modules, "jsonschema", None)   # the jsonschema path is disabled
    pack = tmp_path / "p.yaml"
    pack.write_text("id: t\nname: T\ncrypto_indicators:\n  - {id: rsa, patterns: [rsa]}\n")
    (tmp_path / "src").mkdir()
    assert cli.main(["pq-scan", str(tmp_path / "src"), "--pack", str(pack)]) == 2
    assert "crypto_indicators[0] needs a string 'id' and 'name'" in capsys.readouterr().err
