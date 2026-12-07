"""Coverage for migration-plan grouping and rendering branches (migrate.py)."""

from __future__ import annotations

import json

from asclepius import migrate
from asclepius.engine import Finding


def _v(detail: str, loc: str, cat: str = "quantum-vulnerable") -> Finding:
    return Finding("src", cat, detail, location=loc)


def test_group_separates_deps_and_skips_non_actionable():
    findings = [
        Finding("deps", "quantum-dependency", "pycryptodome (RSA)", location="requirements.txt", ecosystem="pypi"),
        Finding("deps", "quantum-dependency", "node-rsa (RSA)", location="package.json", ecosystem="npm"),
        _v("RSA (Shor-breakable)", "tests/test_x.py:3"),          # test file -> mention, not actionable
        _v("RSA (Shor-breakable)", "README.md:1"),                # doc -> mention
        _v("ML-KEM-768 in use", "src/a.py:1"),                    # already PQ -> no mitigation
        _v("Totally unknown algo", "src/b.py:1"),                 # unknown -> no mitigation
        _v("quantum-safe AES-256", "src/c.py:1", cat="quantum-safe"),
        _v("RSA (Shor-breakable)", "src/z.py:2"),
        _v("RSA (Shor-breakable)", "src/a.py:9"),
    ]
    fams, deps = migrate._group(findings)
    assert [d.ecosystem for d in deps] == ["npm", "pypi"]          # sorted (ecosystem, detail)
    assert [g["family"] for g in fams] == ["RSA"]
    assert fams[0]["locations"] == [("src/a.py:9", "python"), ("src/z.py:2", "python")]


def test_group_orders_vulnerable_before_weakened():
    fams, _ = migrate._group([
        _v("MD5 (legacy hash)", "src/a.py:1", cat="quantum-weakened"),
        _v("MD5 (legacy hash)", "src/b.py:1", cat="quantum-weakened"),
        _v("RSA (Shor-breakable)", "src/c.py:1"),
    ])
    assert [g["family"] for g in fams] == ["RSA", "Legacy hash"]


def test_plan_renders_extra_deps_and_mentions(tmp_path):
    findings = [
        _v("MD5 (legacy hash)", "src/h.py:4", cat="quantum-weakened"),
        _v("RSA (Shor-breakable)", "docs/guide.md:2"),
        Finding("deps", "quantum-dependency", "pycryptodome (RSA)", location="requirements.txt", ecosystem="pypi"),
    ]
    man = migrate.write_migration(tmp_path / "out", "/proj", findings, "9.9.9")
    plan = (tmp_path / "out" / "MIGRATION_PLAN.md").read_text()
    assert "> Weakened/broken, not Shor-breakable" in plan               # Mitigation.extra
    assert "## Dependencies bringing classical crypto" in plan
    assert "`pycryptodome (RSA)`  (requirements.txt)" in plan
    assert "Review 1 non-actionable mention(s)" in plan
    assert man["deps"] == 1 and man["mentions"] == 1 and man["actionable"] == 1


def test_plan_sanitises_hostile_paths():
    data = migrate.plan_data("/x\x1b]0;pwn\x07", "1", [
        Finding("deps", "quantum-dependency", "evil\x1b[31m", location="p\u202ekg.json", ecosystem="npm"),
        _v("RSA (Shor-breakable)", "src/k\x1b[31m.py:1"),
    ])
    for text in (migrate.render_markdown(data), migrate.format_json(data)):
        assert "\x1b" not in text and "\u202e" not in text and "\x07" not in text


def test_scaffold_for_language_without_template():
    assert migrate.scaffold_for("c") is None
    assert migrate.scaffold_for("") is None
    assert migrate.scaffold_for("python") is not None


def test_write_migration_skips_scaffold_for_untemplated_language(tmp_path):
    man = migrate.write_migration(tmp_path / "o", "/p", [_v("RSA (Shor-breakable)", "src/k.c:1")], "1")
    assert man["languages"] == ["c"]
    assert man["files"] == ["MIGRATION_PLAN.md", "migration.json", "scaffold/DEPENDENCIES.md"]   # no pq_hybrid_c.c
    sample = json.loads((tmp_path / "o" / "migration.json").read_text())["samples"][0]
    assert sample["language"] == "c" and sample["code"] is None and sample["file"] is None
    assert "**c**: liboqs" in (tmp_path / "o" / "scaffold" / "DEPENDENCIES.md").read_text()


def test_write_migration_no_actionable(tmp_path):
    man = migrate.write_migration(tmp_path / "o", "/p", [], "1")
    assert man == {"families": 0, "actionable": 0, "mentions": 0, "languages": [], "deps": 0,
                   "files": ["MIGRATION_PLAN.md", "migration.json"]}
    assert "Nothing to migrate" in (tmp_path / "o" / "MIGRATION_PLAN.md").read_text()
    assert not (tmp_path / "o" / "scaffold").exists()
