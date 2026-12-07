"""A `pq-scan --ast` result beside the attestation of the same tree is information on the dashboard, not
"a second scan". The result of another tree is a second scan, also with `ast_scan` true.

Real output of the tool: a tree with Python and Go files, where the syntax-tree scan drops a mention of
an RSA call in a string that the pattern scan of `attest` reports. The page's own crossCheck
(web/integrity.js) runs in Node on the two files."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from asclepius import cli

WEB = Path(cli.__file__).resolve().parent / "web"
FIXTURE = Path(__file__).parent / "fixtures" / "quantum-estate"


def _cross(result: dict, attestation: dict, tmp: Path) -> dict:
    node = shutil.which("node")
    if node is None:
        if os.environ.get("ASCLEPIUS_REQUIRE_NODE") == "1":
            pytest.fail("node is required (ASCLEPIUS_REQUIRE_NODE=1) but not found")
        pytest.skip("node not installed")
    (tmp / "r.json").write_text(json.dumps(result))
    (tmp / "a.json").write_text(json.dumps(attestation))
    script = ("import { crossCheck } from " + json.dumps((WEB / "integrity.js").as_uri()) + ";\n"
              "import { readFileSync } from 'node:fs';\n"
              "const r = JSON.parse(readFileSync(process.argv[1], 'utf8'));\n"
              "const a = JSON.parse(readFileSync(process.argv[2], 'utf8'));\n"
              "process.stdout.write(JSON.stringify(crossCheck(r, a)));\n")
    proc = subprocess.run([node, "--input-type=module", "-e", script, str(tmp / "r.json"), str(tmp / "a.json")],  # noqa: S603
                          capture_output=True, text=True, timeout=60, check=False)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


@pytest.fixture
def tree(tmp_path):
    t = tmp_path / "proj"
    (t / "app").mkdir(parents=True)
    (t / "app" / "a.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
        'HELP = "call rsa.generate_private_key( to make a key"\n'
        "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "k2 = ec.generate_private_key(ec.SECP256R1())\n")
    (t / "app" / "b.go").write_text('package main\nimport "crypto/rsa"\nfunc main() { rsa.GenerateKey(nil, 2048) }\n')
    return t


def _scan(path: Path, capsys, ast: bool) -> dict:
    capsys.readouterr()
    cli.main(["pq-scan", str(path), "--format", "json"] + (["--ast"] if ast else []))
    return json.loads(capsys.readouterr().out)


def _attest(path: Path, tmp: Path) -> dict:
    sec, pub, out = tmp / "k.sec", tmp / "k.pub", tmp / "att.json"
    assert cli.main(["keygen", "--secret-out", str(sec), "--public-out", str(pub)]) == 0
    assert cli.main(["attest", str(path), "--secret", str(sec), "--public", str(pub), "-o", str(out)]) in (0, 1)
    return json.loads(out.read_text())


def test_ast_result_of_the_same_tree_is_information(tree, tmp_path, capsys):
    result = _scan(tree, capsys, ast=True)
    assert result["ast_scan"] is True
    attestation = _attest(tree, tmp_path)
    x = _cross(result, attestation, tmp_path)
    assert x["onlyInAttestation"] or x["onlyInResults"], "the two scans must differ for this test"
    assert x["ok"] is True and x["astInfo"] >= 1


def test_ast_result_of_another_tree_is_a_second_scan(tree, tmp_path, capsys):
    other = tmp_path / "other"
    shutil.copytree(FIXTURE, other)
    result = _scan(other, capsys, ast=True)
    assert result["ast_scan"] is True
    x = _cross(result, _attest(tree, tmp_path), tmp_path)
    assert x["ok"] is False and x["astInfo"] is None


def test_plain_result_of_the_same_tree_is_one_scan(tree, tmp_path, capsys):
    x = _cross(_scan(tree, capsys, ast=False), _attest(tree, tmp_path), tmp_path)
    assert x["ok"] is True and x["astInfo"] is None


def test_policy_result_of_the_same_tree_is_information(tmp_path, capsys, monkeypatch):
    """`pq-scan` with an ignore list beside the attestation of the same tree: the findings only in the
    attestation are exactly the ones that results.json says the policy set aside. Information, not a
    second scan; and a claim of more set-aside findings than the difference is a second scan."""
    t = tmp_path / "proj"
    (t / "app").mkdir(parents=True)
    (t / "app" / "a.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
                                    "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
                                    "k2 = ec.generate_private_key(ec.SECP256R1())\n")
    pol = tmp_path / "pol.yml"
    pol.write_text('ignore:\n  - {category: quantum-vulnerable, location: "*app/a.py*"}\n')
    capsys.readouterr()
    cli.main(["pq-scan", str(t), "--format", "json", "--policy", str(pol)])
    result = json.loads(capsys.readouterr().out)
    assert result["gating"]["suppressed"] >= 1
    attestation = _attest(t, tmp_path)
    x = _cross(result, attestation, tmp_path)
    assert x["ok"] is True and x["policyInfo"] == result["gating"]["suppressed"]
    result["gating"]["suppressed"] += 7   # an unsigned claim of more than the difference
    assert _cross(result, attestation, tmp_path)["ok"] is False
