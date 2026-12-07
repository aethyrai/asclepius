"""`asclepius migrate` — reviewable plan + scaffold, deterministic, never mutates source."""

from asclepius import cli


def _fixture(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "keys.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import x25519, ed25519\n"
        "x25519.X25519PrivateKey.generate()\n"
        "ed25519.Ed25519PrivateKey.generate()\n")
    (src / "sign.rs").write_text("use ed25519_dalek::SigningKey;\nlet sk = SigningKey::generate();\n")
    return src


def test_migrate_writes_disambiguated_plan_and_scaffold(tmp_path):
    src = _fixture(tmp_path)
    out = tmp_path / "out"
    assert cli.main(["migrate", str(src), "-o", str(out)]) == 0
    plan = (out / "MIGRATION_PLAN.md").read_text()
    # the disambiguation must be visible: KEX -> ML-KEM (+hybrid), signature -> ML-DSA
    assert "key-exchange" in plan and "ML-KEM-768" in plan and "X25519MLKEM768" in plan
    assert "signature" in plan and "ML-DSA-65" in plan
    assert "- [ ]" in plan                                   # per-finding checklist
    # scaffolds for both detected languages; Rust points at the public ml-kem / ml-dsa crates
    assert (out / "scaffold" / "pq_hybrid_python.py").is_file()
    assert "ml_dsa" in (out / "scaffold" / "pq_hybrid_rust.rs").read_text()
    assert (out / "scaffold" / "DEPENDENCIES.md").is_file()


def test_migrate_never_mutates_source(tmp_path):
    src = _fixture(tmp_path)
    before = {p.name: p.read_text() for p in src.iterdir()}
    cli.main(["migrate", str(src), "-o", str(tmp_path / "o")])
    assert {p.name: p.read_text() for p in src.iterdir()} == before


def test_migrate_is_deterministic(tmp_path):
    src = _fixture(tmp_path)
    cli.main(["migrate", str(src), "-o", str(tmp_path / "a")])
    cli.main(["migrate", str(src), "-o", str(tmp_path / "b")])
    assert (tmp_path / "a" / "MIGRATION_PLAN.md").read_text() == \
           (tmp_path / "b" / "MIGRATION_PLAN.md").read_text()


def test_migrate_refuses_nonempty_output_without_force(tmp_path):
    src = _fixture(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    (out / "keep.txt").write_text("x")
    assert cli.main(["migrate", str(src), "-o", str(out)]) == 2          # refuse: would clobber
    assert cli.main(["migrate", str(src), "-o", str(out), "--force"]) == 0  # explicit override


def test_migrate_rejects_bad_input_and_output_paths(tmp_path):
    src = _fixture(tmp_path)
    # input that isn't a directory -> exit 2 (not a silent empty "success")
    assert cli.main(["migrate", str(src / "keys.py"), "-o", str(tmp_path / "o1")]) == 2
    assert cli.main(["migrate", str(tmp_path / "nope"), "-o", str(tmp_path / "o2")]) == 2
    # output path that exists as a FILE -> exit 2 (must not crash on iterdir())
    afile = tmp_path / "afile"
    afile.write_text("x")
    assert cli.main(["migrate", str(src), "-o", str(afile)]) == 2


def test_migrate_clean_tree_yields_nothing_to_migrate(tmp_path):
    src = tmp_path / "clean"
    src.mkdir()
    (src / "readme.md").write_text("no cryptography here\n")
    out = tmp_path / "o"
    assert cli.main(["migrate", str(src), "-o", str(out)]) == 0
    assert "Nothing to migrate" in (out / "MIGRATION_PLAN.md").read_text()
