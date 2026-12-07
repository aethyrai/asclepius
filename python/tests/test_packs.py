from asclepius import packs


def test_load_pq_pack():
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    assert pack.id == "pq-readiness"
    assert {r.id for r in pack.crypto_rules} >= {"rsa", "ecc"}
    assert pack.crypto_dependencies


def test_normalize_name_equivalence():
    assert packs.normalize_name("magique_ai") == packs.normalize_name("magique-ai")
    assert packs.normalize_name("Dynamo.Release") == "dynamo-release"


def test_validate_accepts_valid():
    data = {"id": "ok-pack", "name": "Fine", "references": ["https://example.com/rules"],
            "crypto_indicators": [{"id": "rsa", "name": "RSA", "patterns": ["rsa"]}]}
    assert packs.validate_data(data) == []


def test_validate_rejects_missing_required():
    errs = packs.validate_data({"name": "no id here"})
    assert any("id" in e for e in errs)


def test_validate_rejects_bad_id():
    errs = packs.validate_data({"id": "Bad ID!", "name": "x"})
    assert errs


def test_resolve_pack_unknown_raises():
    try:
        packs.resolve_pack("does-not-exist-pack-xyz")
    except packs.PackError:
        return
    raise AssertionError("expected PackError for unknown pack id")
