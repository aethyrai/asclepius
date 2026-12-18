"""`asc dashboard --baseline FILE`: the Changes view shows the new, unchanged and fixed findings
against a baseline that `asc pq-scan --write-baseline` wrote."""
import json

from asclepius import cli, ownreports

RSA = "from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(65537, 2048)\n"


def _tree(tmp_path):
    tree = tmp_path / "repo"
    tree.mkdir()
    (tree / "old.py").write_text(RSA)
    (tree / "gone.py").write_text(RSA)
    return tree


def test_the_build_states_the_changes_against_the_baseline(tmp_path):
    tree = _tree(tmp_path)
    base = tmp_path / "base.json"
    assert cli.main(["pq-scan", str(tree), "--write-baseline", str(base)]) == 0
    (tree / "gone.py").unlink()
    (tree / "new.py").write_text(RSA)
    out = tmp_path / "site"
    assert cli.main(["dashboard", str(tree), "--build", str(out), "--no-open", "--baseline", str(base)]) == 0
    result = json.loads((out / "results.json").read_text())
    gating = result["gating"]["baseline"]
    assert gating["path"] == str(base)
    assert gating["new"] >= 1 and gating["fixed"] >= 1 and gating["unchanged"] >= 1
    status = {f["location"].rsplit("/", 1)[-1].split(":")[0]: f["baseline_status"] for f in result["findings"]}
    assert status["new.py"] == "new" and status["old.py"] == "unchanged"
    assert result["gating"]["fail_on"] == "never"      # the page gates nothing
    ctx = ownreports.Context(ownreports._bundled_context().known_details, ownreports._bundled_context().rules,
                             root=str(tree.resolve()))
    assert ownreports.report_kind(result, ctx) == "result"


def test_a_missing_baseline_file_is_an_error_not_all_new(tmp_path, capsys):
    tree = _tree(tmp_path)
    out = tmp_path / "site"
    assert cli.main(["dashboard", str(tree), "--build", str(out), "--no-open",
                     "--baseline", str(tmp_path / "nope.json")]) == 2
    assert "baseline file not found" in capsys.readouterr().err
    assert not out.exists()


def test_a_baseline_needs_a_scan(tmp_path, capsys):
    base = tmp_path / "base.json"
    base.write_text('{"baseline_counts": {}}')
    assert cli.main(["dashboard", "--no-scan", "--build", str(tmp_path / "s"), "--no-open",
                     "--baseline", str(base)]) == 2
    assert "--baseline needs a scan" in capsys.readouterr().err


def test_without_a_baseline_the_result_has_no_gating(tmp_path):
    tree = _tree(tmp_path)
    out = tmp_path / "site"
    assert cli.main(["dashboard", str(tree), "--build", str(out), "--no-open"]) == 0
    assert "gating" not in json.loads((out / "results.json").read_text())
