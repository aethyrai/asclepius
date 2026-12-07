"""The parsers must never crash on hostile/garbage input — they fail closed, not loud."""

import pytest

from asclepius import engine, packs


def test_yaml_alias_bomb_rejected():
    bomb = "id: t\nname: t\nx: &a [1, 1]\ny: *a\n"  # any alias use -> rejected
    with pytest.raises(packs.PackError):
        packs.safe_load_yaml(bomb)


def test_safe_load_yaml_normal_ok():
    assert packs.safe_load_yaml("id: t\nname: t\n")["id"] == "t"


def test_validate_data_non_dict_returns_errors():
    for junk in [None, [], "x", 5]:
        assert packs.validate_data(junk)  # returns errors, no exception


def test_deeply_nested_json_does_not_crash(tmp_path):
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 4000 + "]" * 4000)  # blows Python's recursion limit
    assert engine._load_json_capped(str(deep)) is None  # RecursionError caught, no crash


def test_redos_pattern_is_skipped_not_hung(tmp_path):
    assert engine._is_risky_regex("(a+)+$")  # detected as catastrophic-backtracking
    pack = packs.Pack(id="t", name="t",
                      crypto_rules=[packs.CryptoRule(id="redos", name="redos", patterns=("(a+)+$",))])
    (tmp_path / "x.txt").write_text("a" * 120 + "b")  # would hang a vulnerable engine
    assert engine.scan_crypto(pack, [str(tmp_path)]) == []  # rule skipped, returns immediately


def test_read_text_capped_skips_symlink(tmp_path):
    real = tmp_path / "real.txt"
    real.write_text("secret")
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(real)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unsupported on this platform")
    assert engine._read_text_capped(str(link)) is None  # lstat -> symlink not followed
