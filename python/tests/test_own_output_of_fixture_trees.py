"""The tool ignores its own output in EVERY real tree that the tests hold.

Two defects of one class passed a test of one finding in one report: a JSON Web Key (review O1) and
an ECDHE suite beside a selector keyword in one CBOM (review O3). A real tree holds combinations. So
this test takes each fixture directory, writes each output of the tool INTO the tree, and asserts
that the next scan gives the same findings, that a second attestation has the same digest, and that
each file the tool wrote is own output. A new fixture directory extends the test."""
import json
import shutil
from pathlib import Path

import fake_signer
import pytest

from asclepius import cli, ownreports, packs

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
FIXTURES = Path(__file__).parent / "fixtures"
TREES = sorted(
    [p for p in (FIXTURES / "configs").iterdir() if p.is_dir()]
    + [p / "positive" for p in (FIXTURES / "detect").iterdir() if (p / "positive").is_dir()]
    + [FIXTURES / "quantum-estate"])
EXTRA = {
    "jwk-file": {"jwk.json": '{"kty": "RSA", "n": "abc", "e": "AQAB"}\n'},
    "suite-and-selector": {"nginx.conf": "ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:HIGH;\n"},
    "selector-only": {"nginx.conf": "ssl_ciphers HIGH:!aNULL:!MD5;\nssl_protocols all;\n"},
    # trees of the reviewer's sweep that must stay green
    "embedded-keys": {
        ".env": 'TLS_KEY="-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\\n'
                '-----END PRIVATE KEY-----"\n',
        "secret.yaml": "apiVersion: v1\nkind: Secret\ndata:\n  tls.key: "
                       "LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQpNSUlFcEFJQkFBS0NBUUVB"
                       "Ci0tLS0tRU5EIFJTQSBQUklWQVRFIEtFWS0tLS0tCg==\n",
        "split.py": 'KEY = ("-----BEGIN EC PRIVATE KEY-----\\n"\n       "MHcCAQEEIA\\n"\n'
                    '       "-----END EC PRIVATE KEY-----\\n")\n'},
    "pq-names-and-a-marker": {
        "kem.py": "from oqs import KeyEncapsulation\nkem = KeyEncapsulation('ML-KEM-768')\n"
                  "sig = 'ML-DSA-65'\n",
        "old.py": "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # pq-allow: legacy peer\n",
        "sshd_config": "KexAlgorithms mlkem768x25519-sha256\n"},
    "source-in-three-languages": {
        "a.py": "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        "b.js": "const k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n",
        "c.go": "priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n",
        "requirements.txt": "paramiko==3.4.0\n", "package.json": '{"dependencies": {"node-rsa": "1.1.1"}}\n'},
    "ssh-and-keys": {"sshd_config": "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\n"
                                    "HostKeyAlgorithms ssh-rsa,ecdsa-sha2-nistp256\n",
                     "server.key": "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIE\n-----END ENCRYPTED PRIVATE KEY-----\n",
                     "a.py": "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
                             "h = hashlib.md5(b'x')\n",
                     "requirements.txt": "paramiko==3.4.0\n"},
}


def _findings(tree, capsys):
    capsys.readouterr()
    assert cli.main(["pq-scan", str(tree), "--format", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    return sorted((f["category"], f["detail"], f["location"]) for f in out["findings"])


def _check(tree, tmp_path, capsys):
    sec, pub = tmp_path / "k.sec", tmp_path / "k.pub"
    assert cli.main(["keygen", "--secret-out", str(sec), "--public-out", str(pub)]) == 0
    before = _findings(tree, capsys)
    digest = cli._attestation_dict(PACK, str(tree), None, None, module=fake_signer.MODULE)["subject"]["content_digest"]
    written = []
    for fmt, name in (("json", "scan.json"), ("sarif", "scan.sarif"), ("cbom", "scan.cbom.json")):
        capsys.readouterr()
        assert cli.main(["pq-scan", str(tree), "--format", fmt]) == 0
        (tree / name).write_text(capsys.readouterr().out)
        written.append(name)
    assert cli.main(["pq-scan", str(tree), "--write-baseline", str(tree / "asclepius-baseline.json")]) == 0
    for framework in ("nist-800-53", "omb-m-26-15"):
        out = tree / f"att-{framework}.json"
        assert cli.main(["attest", str(tree), "--secret", str(sec), "--public", str(pub), "--framework", framework,
                         "-o", str(out)]) == 0
        written += [out.name, out.name[:-5] + ".cbom.json"]
    assert cli.main(["migrate", str(tree), "-o", str(tree / "plan")]) == 0
    assert cli.main(["migrate", str(tree), "-o", str(tree / "plan-omb"), "--framework", "omb-m-26-15"]) == 0
    assert cli.main(["dashboard", str(tree), "--build", str(tree / "dash"), "--no-open", "--secret", str(sec),
                     "--public", str(pub)]) == 0
    written += ["asclepius-baseline.json", "plan/migration.json", "plan/MIGRATION_PLAN.md",
                "plan-omb/migration.json", "plan-omb/MIGRATION_PLAN.md", "dash/results.json", "dash/migration.json",
                "dash/attestation.json", "dash/attestation.cbom.json", "dash/index.html"]
    own = {p[len(str(tree.resolve())) + 1:] for p in ownreports.own_report_files(
        str(tree), cli._own_assets(), ownreports.context_for(PACK))}
    assert set(written) <= own, sorted(set(written) - own)
    assert _findings(tree, capsys) == before
    for _ in range(2):
        again = cli._attestation_dict(PACK, str(tree), None, None, module=fake_signer.MODULE)
        assert again["subject"]["content_digest"] == digest


@pytest.mark.parametrize("fixture", TREES, ids=lambda p: "/".join(p.parts[-2:]))
def test_each_fixture_tree_ignores_each_output_of_the_tool(fixture, tmp_path, capsys):
    tree = tmp_path / "tree"                 # a copy OUTSIDE tests/: the relevance of a real project
    shutil.copytree(fixture, tree)
    _check(tree, tmp_path, capsys)


@pytest.mark.parametrize("name", sorted(EXTRA))
def test_each_known_combination_ignores_each_output_of_the_tool(name, tmp_path, capsys):
    tree = tmp_path / "tree"
    tree.mkdir()
    for file_name, text in EXTRA[name].items():
        (tree / file_name).write_text(text)
    _check(tree, tmp_path, capsys)


def test_the_loop_has_each_fixture_directory():
    assert len(TREES) == 11 and all(any(p.iterdir()) for p in TREES)
