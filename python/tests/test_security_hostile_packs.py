"""Hostile-input regression tests for pack loading and the trust path.

A community pack is attacker-influenced. Loading one must never crash with a traceback (only
PackError), and the trust path must fail closed, not open. Each test pins a bug found in a hostile pass.
"""


import pytest

from asclepius import cli, packs


def _load(txt: str):
    return packs.from_dict(packs.safe_load_yaml(txt))


# --- F3: deeply-nested YAML must raise PackError, not an uncaught RecursionError ---
def test_deeply_nested_yaml_raises_packerror():
    with pytest.raises(packs.PackError):
        packs.safe_load_yaml("a: " + "[" * 6000 + "]" * 6000)


# --- F4: type-confusion in a default (no-jsonschema) install must be rejected, not crash/corrupt ---
@pytest.mark.parametrize("txt", [
    "{id: x, name: x, references: 'ABC'}",                                   # bare str (would list()-shred)
    "{id: x, name: x, crypto_indicators: {rsa: 1}}",                         # mapping, not a list
    "{id: x, name: x, crypto_indicators: [{id: a, patterns: [x], status: bogus}]}",  # unknown status
    "{id: x, name: x, crypto_dependencies: [{name: p, algorithms: 'RSA'}]}",  # algorithms str
    "{id: x, name: x, crypto_dependencies: [{name: p, ecosystem: 123}]}",     # non-str ecosystem
])
def test_hostile_pack_types_rejected_cleanly(txt):
    with pytest.raises(packs.PackError):
        _load(txt)


def test_shipped_packs_still_load():
    found = packs.list_builtin_packs()
    assert found
    for f in found:
        packs.load_pack(f)


def test_legit_pack_with_hyphens_loads():
    p = _load("id: x\nname: x\ncrypto_dependencies:\n  - {name: requests-oauthlib, ecosystem: PyPI}\n")
    assert p.crypto_dependencies[0].name == "requests-oauthlib"
    assert p.crypto_dependencies[0].ecosystem == "pypi"


# --- H3: an explicit --key that's unreadable must fail closed, never fall through ---
def test_explicit_missing_trust_key_fails_closed(monkeypatch):
    monkeypatch.setenv("ASCLEPIUS_TRUST_KEY", "/tmp/attacker-controlled.pub")
    with pytest.raises(packs.PackError):
        cli._resolve_trust_key("/no/such/key.pub")   # must NOT silently use the env key


def test_scan_is_deterministic(tmp_path):
    from asclepius import engine, packs
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    for i in range(15):
        (tmp_path / f"f{i}.py").write_text("rsa.generate_private_key()\nimport hashlib\nhashlib.md5(b'x')\n")
    a = [(f.category, f.location) for f in engine.scan_crypto(pack, [str(tmp_path)])]
    b = [(f.category, f.location) for f in engine.scan_crypto(pack, [str(tmp_path)])]
    assert a == b   # same tree → identical findings (order-stable)
