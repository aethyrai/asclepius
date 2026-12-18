"""The status file: open, accepted, in progress or done, for each finding, kept offline.

A finding has a fingerprint that does not change when its line moves: the rule text, the path
relative to the scan root and the text of the line. `--write-status FILE` adds every new finding as
`open`; `--status FILE` shows each state in the outputs. A state never changes a gate or
quantum_ready: "accepted" is a decision of a person, not a fix.
"""
import json

import pytest

from asclepius import cli, ownreports, packs, status

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
RSA = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\n"


def _tree(tmp_path):
    tree = tmp_path / "repo"
    (tree / "app").mkdir(parents=True)
    (tree / "app" / "keys.py").write_text(RSA)
    return tree


def _json(tree, *extra, capsys):
    capsys.readouterr()                      # drop the text of an earlier command of the test
    code = cli.main(["pq-scan", str(tree), "--format", "json", *extra])
    return code, json.loads(capsys.readouterr().out)


def test_a_fingerprint_survives_a_moved_line_and_a_moved_tree(tmp_path, capsys):
    tree = _tree(tmp_path)
    _, first = _json(tree, capsys=capsys)
    (tree / "app" / "keys.py").write_text("# a new first line\n\n" + RSA)
    _, moved = _json(tree, capsys=capsys)
    other = tmp_path / "elsewhere"
    (tree).rename(other)
    _, copied = _json(other, capsys=capsys)
    fps = [sorted(f["fingerprint"] for f in out["findings"]) for out in (first, moved, copied)]
    assert fps[0] == fps[1] == fps[2] and all(fp.startswith("fp:") for fp in fps[0])


def test_two_equal_lines_get_two_fingerprints(tmp_path, capsys):
    tree = _tree(tmp_path)
    (tree / "app" / "keys.py").write_text(RSA + RSA)
    _, out = _json(tree, capsys=capsys)
    fps = [f["fingerprint"] for f in out["findings"]]
    assert len(fps) == len(set(fps))


def test_write_status_adds_new_findings_as_open_and_keeps_entries(tmp_path, capsys):
    tree = _tree(tmp_path)
    st = tmp_path / "status.yml"
    assert cli.main(["pq-scan", str(tree), "--write-status", str(st)]) == 0
    data = packs.safe_load_yaml(st.read_text())
    assert data["version"] == 1 and data["findings"]
    assert {e["status"] for e in data["findings"]} == {"open"}
    data["findings"][0].update(status="accepted", owner="pki-team", note="replaced in Q3")
    st.write_text(status.dump(data))
    (tree / "app" / "more.py").write_text("from cryptography.hazmat.primitives.asymmetric import ec\n"
                                          "k = ec.generate_private_key(ec.SECP256R1())\n")
    assert cli.main(["pq-scan", str(tree), "--write-status", str(st)]) == 0
    again = packs.safe_load_yaml(st.read_text())
    assert again["findings"][0]["status"] == "accepted" and again["findings"][0]["owner"] == "pki-team"
    assert len(again["findings"]) > len(data["findings"])
    assert "more.py" in " ".join(e["location"] for e in again["findings"])


def _accept_all(tree, tmp_path, state="accepted"):
    st = tmp_path / "status.yml"
    assert cli.main(["pq-scan", str(tree), "--write-status", str(st)]) == 0
    data = packs.safe_load_yaml(st.read_text())
    for e in data["findings"]:
        e.update(status=state, owner="pki-team", note="tracked in PKI-12")
    st.write_text(status.dump(data))
    return st


def test_status_shows_in_the_result_and_never_changes_the_gate(tmp_path, capsys):
    tree = _tree(tmp_path)
    st = _accept_all(tree, tmp_path)
    code, out = _json(tree, "--status", str(st), "--fail-on-vulnerable", capsys=capsys)
    assert code == 1                                   # accepted is not fixed
    rsa = next(f for f in out["findings"] if f["category"] == "quantum-vulnerable")
    assert rsa["status"] == {"state": "accepted", "owner": "pki-team", "note": "tracked in PKI-12"}
    tr = out["tracking"]
    assert tr["path"] == str(st) and tr["accepted"] >= 1 and tr["not_found"] == 0
    assert tr["sha256"].startswith("sha256:")
    ctx = ownreports.Context(ownreports._bundled_context().known_details, ownreports._bundled_context().rules,
                             root=str(tree.resolve()))
    assert ownreports.report_kind(out, ctx) == "result"


def test_a_forged_or_stale_status_in_a_report_is_not_own_output(tmp_path, capsys):
    tree = _tree(tmp_path)
    st = _accept_all(tree, tmp_path)
    _, out = _json(tree, "--status", str(st), capsys=capsys)
    ctx = ownreports.Context(ownreports._bundled_context().known_details, ownreports._bundled_context().rules,
                             root=str(tree.resolve()))
    forged = json.loads(json.dumps(out))
    forged["findings"][0]["status"]["note"] = "rsa.generate_private_key"
    assert ownreports.report_kind(forged, ctx) is None
    st.write_text(st.read_text().replace("PKI-12", "PKI-13"))
    assert ownreports.report_kind(out, ctx) is None    # the file changed: its hash no longer matches


def test_done_but_still_found_is_counted_and_shown(tmp_path, capsys):
    tree = _tree(tmp_path)
    st = _accept_all(tree, tmp_path, state="done")
    _, out = _json(tree, "--status", str(st), capsys=capsys)
    assert out["tracking"]["done_but_found"] >= 1
    capsys.readouterr()
    cli.main(["pq-scan", str(tree), "--status", str(st)])
    assert "marked done, still found" in capsys.readouterr().out


def test_an_entry_whose_finding_is_gone_is_counted(tmp_path, capsys):
    tree = _tree(tmp_path)
    st = _accept_all(tree, tmp_path)
    (tree / "app" / "keys.py").write_text("print('no crypto here')\n")
    _, out = _json(tree, "--status", str(st), capsys=capsys)
    assert out["tracking"]["not_found"] >= 1


def test_sarif_carries_the_fingerprint_and_the_state(tmp_path, capsys):
    tree = _tree(tmp_path)
    st = _accept_all(tree, tmp_path)
    capsys.readouterr()
    cli.main(["pq-scan", str(tree), "--format", "sarif", "--status", str(st)])
    run = json.loads(capsys.readouterr().out)["runs"][0]
    r = run["results"][0]
    assert r["partialFingerprints"]["asclepius/v1"].startswith("fp:")
    assert r["properties"]["status"] == "accepted"


@pytest.mark.parametrize("text", [
    "findings: [{id: 'fp:0123456789abcdef', status: wontfix}]",
    "findings: [{id: 'not-a-fingerprint', status: open}]",
    "findings: [{id: 'fp:0123456789abcdef', status: open, extra: 1}]",
    "findings: [{id: 'fp:0123456789abcdef', status: open}, {id: 'fp:0123456789abcdef', status: done}]",
    "findings: [{id: 'fp:0123456789abcdef', status: open, owner: [1, 2]}]",
    "version: 2\nfindings: []",
    "findings: 3",
    "[1, 2]",
    "a: &x [1]\nb: *x",
    ": : :",
])
def test_a_malformed_status_file_fails_closed(tmp_path, text, capsys):
    tree = _tree(tmp_path)
    st = tmp_path / "status.yml"
    st.write_text(text)
    assert cli.main(["pq-scan", str(tree), "--status", str(st)]) == 2
    assert "status file" in capsys.readouterr().err


def test_a_missing_or_huge_status_file_fails_closed(tmp_path, capsys):
    tree = _tree(tmp_path)
    assert cli.main(["pq-scan", str(tree), "--status", str(tmp_path / "nope.yml")]) == 2
    big = tmp_path / "big.yml"
    big.write_text("findings: []\n" + "#" * (status.MAX_BYTES + 1))
    assert cli.main(["pq-scan", str(tree), "--status", str(big)]) == 2


def test_status_and_write_status_together_are_refused(tmp_path):
    tree = _tree(tmp_path)
    with pytest.raises(SystemExit) as e:
        cli.main(["pq-scan", str(tree), "--status", "a.yml", "--write-status", "b.yml"])
    assert e.value.code == 2


def test_the_dashboard_build_carries_the_states(tmp_path):
    tree = _tree(tmp_path)
    st = _accept_all(tree, tmp_path)
    out = tmp_path / "site"
    assert cli.main(["dashboard", str(tree), "--build", str(out), "--no-open", "--status", str(st)]) == 0
    result = json.loads((out / "results.json").read_text())
    assert result["tracking"]["accepted"] >= 1
    assert cli.main(["dashboard", str(tree), "--build", str(tmp_path / "s2"), "--no-open",
                     "--status", str(tmp_path / "missing.yml")]) == 2


def test_a_finding_of_a_file_without_a_line_has_a_fingerprint(tmp_path, capsys):
    tree = _tree(tmp_path)
    (tree / "app" / "server.key").write_text("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\n")
    _, out = _json(tree, capsys=capsys)
    key = next(f for f in out["findings"] if f["location"].endswith("server.key"))
    assert key["fingerprint"].startswith("fp:")


def test_the_text_report_names_the_state_and_owner(tmp_path, capsys):
    tree = _tree(tmp_path)
    st = _accept_all(tree, tmp_path)
    capsys.readouterr()
    cli.main(["pq-scan", str(tree), "--status", str(st)])
    assert "[status: accepted, pki-team]" in capsys.readouterr().out


def test_a_report_whose_status_file_is_gone_is_not_own_output(tmp_path, capsys):
    tree = _tree(tmp_path)
    st = _accept_all(tree, tmp_path)
    _, out = _json(tree, "--status", str(st), capsys=capsys)
    st.unlink()
    ctx = ownreports.Context(ownreports._bundled_context().known_details, ownreports._bundled_context().rules,
                             root=str(tree.resolve()))
    assert ownreports.report_kind(out, ctx) is None


def test_a_path_on_another_drive_keeps_its_path(tmp_path, monkeypatch):
    from asclepius.engine import Finding

    def other_drive(path, start):
        raise ValueError("path is on mount 'D:', start on mount 'C:'")
    monkeypatch.setattr(status.os.path, "relpath", other_drive)
    f = Finding("codebase", "quantum-vulnerable", "RSA", "D:/x/a.py:1")
    assert status.fingerprints([f], "C:/repo")[0].startswith("fp:")


def test_an_unreadable_status_file_fails_closed(tmp_path, capsys):
    import os
    if os.geteuid() == 0:
        pytest.skip("root reads any file")
    tree = _tree(tmp_path)
    st = tmp_path / "status.yml"
    st.write_text("findings: []\n")
    st.chmod(0)
    try:
        assert cli.main(["pq-scan", str(tree), "--status", str(st)]) == 2
        assert "cannot be read" in capsys.readouterr().err
    finally:
        st.chmod(0o600)
