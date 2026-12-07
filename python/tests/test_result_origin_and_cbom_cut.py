"""Two rules of "nothing is dropped in silence" (reviews G7-2 and P2).

1. Each scan result names the rule pack file and its hash, from each command that builds a result:
   the dashboard compares that hash with the one in the attestation.
2. A CBOM component lists at most five finding details. When it cuts the list, it says how many."""
import json

from asclepius import cli, ownreports, packs, report
from asclepius.engine import Finding

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
RSA = "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"


def _tree(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text(RSA)
    return src


def test_each_result_names_the_pack_file_and_its_hash(tmp_path, capsys):
    src = _tree(tmp_path)
    sha = "sha256:" + packs.pack_sha256(PACK.source_path)
    assert cli.main(["pq-scan", str(src), "--format", "json"]) == 0
    scan = json.loads(capsys.readouterr().out)
    tui = cli._result_for(PACK, str(src), cli._pq_scan(PACK, str(src)))
    sec, pub = tmp_path / "k.sec", tmp_path / "k.pub"
    assert cli.main(["keygen", "--secret-out", str(sec), "--public-out", str(pub)]) == 0
    assert cli.main(["dashboard", str(src), "--build", str(tmp_path / "site"), "--no-open", "--secret", str(sec),
                     "--public", str(pub)]) == 0
    built = json.loads((tmp_path / "site" / "results.json").read_text())
    att = json.loads((tmp_path / "site" / "attestation.json").read_text())
    for result in (scan, tui, built, cli._scan_result_json(PACK, str(src))):
        assert result["pack_sha256"] == sha == att["pack"]["sha256"]
        assert result["pack_file"] == str(PACK.source_path)
        assert ownreports.is_own_report(result)


def test_a_pack_with_no_file_gives_a_result_with_no_origin(tmp_path):
    from dataclasses import replace

    memory_pack = replace(PACK, source_path=None)
    src = _tree(tmp_path)
    result = cli._result_for(memory_pack, str(src), cli._pq_scan(memory_pack, str(src)))
    assert result["findings"]
    assert "pack_file" not in result and "pack_sha256" not in result


def _rsa(n):
    return Finding("codebase", "quantum-vulnerable", f"RSA (variant {n}) — use ML-KEM", location=f"/r/a{n}.py:1")


def test_a_cbom_component_says_when_it_cuts_its_details():
    assert report._MAX_COMPONENT_DETAILS == 5
    full = json.loads(report.format_cbom([_rsa(n) for n in range(5)]))["components"][0]
    assert [p["name"] for p in full["properties"]].count("asclepius:detail") == 5
    assert "asclepius:details-omitted" not in [p["name"] for p in full["properties"]]
    cut = json.loads(report.format_cbom([_rsa(n) for n in range(8)]))["components"][0]
    props = [(p["name"], p["value"]) for p in cut["properties"]]
    assert [n for n, _v in props].count("asclepius:detail") == 5 and ("asclepius:details-omitted", "3") in props
    assert len(cut["evidence"]["occurrences"]) == 8          # each location is still there


def test_the_schema_accepts_the_count_and_no_other_text():
    ctx = ownreports._bundled_context()
    assert ownreports._property_ok("asclepius:details-omitted", "3", ctx)
    for bad in ("", "three", "-1", "3 rsa.generate_private_key(65537, 2048)", "0"):
        assert not ownreports._property_ok("asclepius:details-omitted", bad, ctx), bad


def test_the_sample_names_the_bundled_pack_and_no_local_path():
    from pathlib import Path

    web = Path(cli.__file__).resolve().parent / "web"
    sample = json.loads((web / "results.sample.json").read_text())
    assert sample["pack_file"] == "asclepius/data/packs/pq-readiness.yaml"
    assert sample["pack_sha256"] == json.loads((web / "attestation.sample.json").read_text())["pack"]["sha256"]
    assert sample["pack_sha256"] == "sha256:" + packs.pack_sha256(PACK.source_path)
    assert ownreports.is_own_report(sample)


# --- a result states whether the syntax-tree scan ran (the page compares it with the attestation) ----
def test_each_result_states_whether_the_syntax_tree_scan_ran(tmp_path, capsys):
    src = _tree(tmp_path)
    assert cli.main(["pq-scan", str(src), "--format", "json"]) == 0
    plain = json.loads(capsys.readouterr().out)
    assert cli.main(["pq-scan", str(src), "--format", "json", "--ast"]) == 0
    with_ast = json.loads(capsys.readouterr().out)
    assert plain["ast_scan"] is False and with_ast["ast_scan"] is True
    assert cli._result_for(PACK, str(src), cli._pq_scan(PACK, str(src)))["ast_scan"] is False    # dashboard, TUI
    for doc in (plain, with_ast):
        assert ownreports.is_own_report(doc)
    assert not ownreports.is_own_report({**plain, "ast_scan": "yes"})
    assert "ast_scan" not in cli._attestation_dict(PACK, str(src), None, None)     # the signed format is unchanged


def test_the_changelog_states_the_keys_of_a_result():
    from pathlib import Path

    log = " ".join((Path(__file__).resolve().parents[2] / "CHANGELOG.md").read_text().split())
    for key in ("`pack_file`", "`pack_sha256`", "`ast_scan`", "`asclepius:detail`", "`asclepius:details-omitted`"):
        assert key in log, key
