from asclepius import packs


def test_bundled_packs_resolve_without_cwd_packs(tmp_path, monkeypatch):
    # Simulate running from an unrelated directory (installed-wheel style):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ASCLEPIUS_PACKS_DIR", raising=False)
    ids = {packs.load_pack(p).id for p in packs.list_builtin_packs()}
    assert "pq-readiness" in ids
