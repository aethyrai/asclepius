"""Release-integrity guards for the packs shipped inside the package.

The bundled pack ships unsigned and no trust key ships with the tool (0.2.0). A stray `.sig` or
`.pub` in the package must fail CI.
"""

from pathlib import Path

import pytest

from asclepius import packs

_PACK_DIR = packs._data_dir() / "packs"
_SHIPPED = sorted(p for p in _PACK_DIR.glob("*.yaml"))


def test_there_are_shipped_packs():
    assert _SHIPPED, "no shipped packs found"


def test_no_signature_and_no_trust_key_ship():
    assert not sorted(packs._data_dir().rglob("*.sig"))
    assert not sorted(packs._data_dir().rglob("*.pub"))


def test_no_compiled_shell_pack_ships():
    # The bash core and its compiled `.pack.sh` packs were removed in 0.2.0.
    assert not sorted(_PACK_DIR.glob("*.pack.sh"))


@pytest.mark.parametrize("pack_yaml", _SHIPPED, ids=lambda p: p.stem)
def test_shipped_pack_loads_with_crypto_rules(pack_yaml: Path):
    pack = packs.load_pack(pack_yaml)
    assert pack.crypto_rules, f"{pack_yaml.name} ships without crypto rules"
