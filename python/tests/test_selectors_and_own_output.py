"""Cipher selector keywords, fake report files, the SSH file match, and the tool's own output."""
import json

import fake_signer
import pytest

from asclepius import cli, configscan, engine, ownreports, packs

pytestmark = pytest.mark.usefixtures("real_signer")   # the signing commands need the signer program

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
RSA = "key = rsa.generate_private_key(65537, 2048)\n"
V, W = "vulnerable", "weakened"


def _scan(tmp_path, name, text):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    cs = configscan.scan_configs_detailed(PACK, [str(tmp_path)])
    return sorted((f.category.split("-")[1], f.detail, f.confidence) for f in cs.findings), cs


# --- N1: a selector keyword selects classical key exchange ----------------------------------------
def test_the_review_tree_of_selector_keywords_is_not_quantum_ready(tmp_path, capsys):
    b = tmp_path / "b"
    b.mkdir()
    (b / "nginx.conf").write_text("ssl_protocols TLSv1.2;\nssl_ciphers HIGH:!aNULL:!MD5;\n")
    (b / "ssl.conf").write_text("SSLCipherSuite ALL:!ADH:!EXPORT:!SSLv2\nSSLProtocol -all +TLSv1.2\n")
    (b / "openssl.cnf").write_text("CipherString = DEFAULT@SECLEVEL=1\n")
    att = cli._attestation_dict(PACK, str(b), None, None, module=fake_signer.MODULE)
    assert att["quantum_ready"] is False and att["summary"]["quantum_vulnerable"] == 3
    assert cli.main(["pq-scan", str(b)]) == 0
    out = capsys.readouterr().out
    assert "TLS: HIGH (selector: expands to classical key exchange) in ssl_ciphers" in out
    assert "no quantum-vulnerable cryptography found" not in out


@pytest.mark.parametrize("word", ["HIGH", "ALL", "DEFAULT", "MEDIUM", "AES", "AES256", "AESGCM", "CHACHA20",
                                  "SHA256", "SHA384", "FIPS", "kPSK"])
def test_a_selector_keyword_is_a_vulnerable_finding_that_gates(tmp_path, word):
    got, cs = _scan(tmp_path, "nginx.conf", f"ssl_ciphers {word};\n")
    assert got == [(V, f"TLS: {word} (selector: expands to classical key exchange) in ssl_ciphers", "high")]
    assert cs.names == []


def test_tls13_suite_names_stay_neutral_and_a_removed_selector_gives_nothing(tmp_path):
    got, cs = _scan(tmp_path, "nginx.conf", "ssl_ciphers TLS_AES_256_GCM_SHA384:!HIGH:-ALL;\n")
    assert got == [] and cs.names == []


def test_a_selector_status_in_a_custom_pack_is_validated():
    p = packs.from_dict({"id": "x", "name": "x", "config_algorithms": {"tls": {"selector": ["HIGH"]}}})
    assert p.config_algorithms["tls"]["selector"] == ("HIGH",)


# --- N2: a fake report does not hide key material -------------------------------------------------
def _result_shape(**extra):
    return {"tool": "asclepius", "version": "0.2.0", "pack": "pq-readiness", "targets_scanned": ["codebase"],
            "clean": True, "indicators_found": 0, "findings": [], **extra}


@pytest.mark.parametrize("extra", [
    {"kty": "RSA", "n": "abc", "e": "AQAB", "d": "secret", "p": "x", "q": "y"},          # a private JWK
    {"note": "rsa.generate_private_key(65537, 2048)"},                                   # an unknown key
    {"coverage": {"hidden": "rsa.generate_private_key(65537, 2048)"}},                     # nested unknown key
    {"findings": [{"category": "quantum-safe", "detail": "x", "location": "y", "kty": "RSA"}]},
    {"findings": [{"category": "made-up", "detail": "x", "location": "y"}]},             # unknown category
    {"findings": [{"category": "quantum-safe", "detail": "x" * 20000, "location": "y"}]},  # oversize string
    {"pack": ["pq-readiness"]},                                                          # wrong type
])
def test_a_report_shape_with_anything_extra_is_scanned(tmp_path, extra):
    (tmp_path / "fake.json").write_text(json.dumps(_result_shape(**extra), indent=2))
    assert ownreports.own_report_files(str(tmp_path)) == []


def test_the_review_fake_report_with_a_private_jwk_is_found(tmp_path, capsys):
    (tmp_path / "fake.json").write_text(json.dumps(_result_shape(
        kty="RSA", n="abc", e="AQAB", d="secret", p="x", q="y", code="rsa.generate_private_key(65537, 2048)"),
        indent=2))
    assert cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable", "--format", "json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert any("fake.json" in f["location"] for f in out["findings"])
    assert out["coverage"]["own_reports_skipped"] == {"count": 0, "sample": []}


def test_every_real_output_of_the_tool_passes_the_exact_schema(tmp_path, capsys):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text(RSA + "h = hashlib.md5(b'x')\n")
    (src / "requirements.txt").write_text("paramiko==3.4.0\n")
    (src / "sshd_config").write_text("KexAlgorithms curve25519-sha256,brand-new@example.org\n")
    pk_sk = tmp_path / "k.sec", tmp_path / "k.pub"
    assert cli.main(["keygen", "--secret-out", str(pk_sk[0]), "--public-out", str(pk_sk[1])]) == 0
    pol = tmp_path / "p.yml"
    pol.write_text("fail_on: never\nrisk: {overrides: [{path: 'x/**', data_lifetime_years: 3}]}\n")
    base = tmp_path / "asclepius-baseline.json"
    assert cli.main(["pq-scan", str(src), "--write-baseline", str(base), "--policy", str(pol)]) == 0
    capsys.readouterr()
    docs = {}
    for fmt in ("json", "sarif", "cbom"):
        assert cli.main(["pq-scan", str(src), "--format", fmt, "--baseline", str(base), "--policy", str(pol)]) == 0
        docs[fmt] = json.loads(capsys.readouterr().out)
    assert cli.main(["attest", str(src), "--secret", str(pk_sk[0]), "--public", str(pk_sk[1]),
                     "--framework", "nist-800-53", "-o", str(tmp_path / "att.json"), "--policy", str(pol)]) == 0
    docs["attestation"] = json.loads((tmp_path / "att.json").read_text())
    docs["attestation-cbom"] = json.loads((tmp_path / "att.cbom.json").read_text())
    docs["baseline"] = json.loads(base.read_text())
    for fw in ((), ("--framework", "omb-m-26-15")):
        out = tmp_path / ("plan" + str(len(fw)))
        assert cli.main(["migrate", str(src), "-o", str(out), "--policy", str(pol), *fw]) == 0
        docs["migration" + str(len(fw))] = json.loads((out / "migration.json").read_text())
    assert cli.main(["dashboard", str(src), "--build", str(tmp_path / "dash"), "--no-open", "--policy", str(pol)]) == 0
    docs["dashboard-result"] = json.loads((tmp_path / "dash" / "results.json").read_text())
    docs["dashboard-migration"] = json.loads((tmp_path / "dash" / "migration.json").read_text())
    for name, doc in docs.items():
        assert ownreports.is_own_report(doc), name


# --- N3: a source file is not SSH settings --------------------------------------------------------
@pytest.mark.parametrize("name", ["ssh_config.py", "sshconfig.go", "ssh-config-notes.md", "ssh_config.rs",
                                  "sshd_config.json", "ssh_config.yaml", "ssh_config_test.js"])
def test_a_source_or_document_file_is_not_parsed_as_ssh_settings(tmp_path, name):
    got, cs = _scan(tmp_path, name, 'ciphers = default_ciphers()\nmacs = ["hmac-sha1"]\n'
                                    'hostkey = load("/etc/ssh/ssh_host_rsa_key")\nCiphers are listed here.\n')
    assert got == [] and cs.names == [] and cs.owned == set() and cs.files_read == 0


def test_real_ssh_settings_names_are_still_read(tmp_path):
    for name in ("sshd_config", "ssh_config.j2", "my_sshd_config", "sshd_config.bak"):
        got, _ = _scan(tmp_path / name.replace(".", "_"), name, "MACs hmac-sha1\n")
        assert got == [(W, "SSH: hmac-sha1 in MACs", "high")], name


# --- N4 / N5: more own output ---------------------------------------------------------------------
@pytest.fixture
def tree(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text(RSA)
    sec = tmp_path / "k.sec"
    assert cli.main(["keygen", "--secret-out", str(sec), "--public-out", str(tmp_path / "k.pub")]) == 0
    return src, sec


def _only_a_py(src, capsys):
    capsys.readouterr()
    assert cli.main(["pq-scan", str(src), "--format", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    return {f["location"].split(str(src) + "/")[1].split(":")[0] for f in out["findings"]}, out


def test_baseline_sarif_and_dashboard_build_in_the_tree_are_not_scanned(tree, capsys):
    src, _ = tree
    assert cli.main(["pq-scan", str(src), "--write-baseline", str(src / "asclepius-baseline.json")]) == 0
    capsys.readouterr()
    assert cli.main(["pq-scan", str(src), "--format", "sarif"]) == 0
    (src / "scan.sarif").write_text(capsys.readouterr().out)
    assert cli.main(["dashboard", str(src), "--build", str(src / "dash"), "--no-open"]) == 0
    files, out = _only_a_py(src, capsys)
    assert files == {"a.py"}
    skipped = {p.split(str(src) + "/")[1] for p in ownreports.own_report_files(str(src), cli._own_assets())}
    reports = {"asclepius-baseline.json", "scan.sarif", "dash/results.json", "dash/migration.json"}
    assert skipped == reports | {"dash/" + name for name in cli.WEB_RUNTIME}   # every shipped web file
    assert out["coverage"]["own_reports_skipped"]["count"] == len(reports) + len(cli.WEB_RUNTIME)


def test_a_changed_copy_of_a_dashboard_asset_is_scanned(tree, capsys):
    src, _ = tree
    assert cli.main(["dashboard", str(src), "--build", str(src / "dash"), "--no-open"]) == 0
    js = src / "dash" / "app.js"
    js.write_text(js.read_text() + "\nvar k = rsa.generate_private_key(65537, 2048);\n")
    files, _ = _only_a_py(src, capsys)
    assert "dash/app.js" in files


def test_a_report_without_a_json_suffix_is_skipped(tree, capsys):
    src, sec = tree
    for _ in range(2):
        assert cli.main(["attest", str(src), "--secret", str(sec), "-o", str(src / "evidence")]) == 0
    first = json.loads((src / "evidence").read_text())
    assert cli.main(["attest", str(src), "--secret", str(sec), "-o", str(src / "evidence")]) == 0
    again = json.loads((src / "evidence").read_text())
    assert again["subject"]["content_digest"] == first["subject"]["content_digest"]
    assert again["summary"] == first["summary"] and again["subject"]["files_scanned"] == 1
    assert _only_a_py(src, capsys)[0] == {"a.py"}


def test_migration_scaffold_files_are_skipped_only_when_unchanged(tree, capsys):
    src, _ = tree
    assert cli.main(["migrate", str(src), "-o", str(src / "asclepius-migration")]) == 0
    scaffold = src / "asclepius-migration" / "scaffold" / "pq_hybrid_python.py"
    assert scaffold.is_file()
    own = ownreports.own_report_files(str(src), cli._own_assets())
    assert str(scaffold.resolve()) in own
    scaffold.write_text(scaffold.read_text() + "\n# edited by the team\n")
    assert str(scaffold.resolve()) not in ownreports.own_report_files(str(src), cli._own_assets())


# --- N6: one entry for a template expression ------------------------------------------------------
@pytest.mark.parametrize("line", [
    "ssl_ciphers {{ nginx_ciphers }};", "ssl_ciphers {% for c in ciphers %}{{ c }}:{% endfor %};",
    "ssl_ciphers <%= @ciphers %>;", "ssl_ciphers ${TLS_CIPHERS};", "ssl_ciphers $tls_ciphers;",
])
def test_a_template_expression_is_one_scope_entry(tmp_path, line):
    got, cs = _scan(tmp_path, "nginx.conf.j2", line + "\nssl_protocols TLSv1;\n")
    assert got == [(W, "TLS: TLSv1 in ssl_protocols", "high")]
    assert cs.names == []
    assert cs.templated == [str(tmp_path.resolve() / "nginx.conf.j2") + ":1"]
    assert cs.blocks_readiness


def test_a_templated_ssh_value_and_the_scope_output(tmp_path, capsys):
    (tmp_path / "sshd_config.j2").write_text("KexAlgorithms {{ kex | join(',') }}\n")
    assert cli.main(["pq-scan", str(tmp_path), "--format", "json"]) == 0
    cap = capsys.readouterr()
    scope = json.loads(cap.out)["coverage"]
    assert scope["templated_settings"]["count"] == 1 and scope["unclassified_config_algorithms"]["count"] == 0
    assert "1 settings directive(s) take their value from a template" in cap.err
    assert cli._attestation_dict(PACK, str(tmp_path), None, None)["coverage"]["settings"]["templated"] == 1


# --- N7: a blocked scan never reads as clean ------------------------------------------------------
def test_a_blocked_scan_does_not_print_the_clean_sentence_or_set_clean(tmp_path, capsys):
    (tmp_path / "sshd_config").write_text("KexAlgorithms brand-new-kex@example.org\n")
    assert cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable"]) == 2
    out = capsys.readouterr().out
    assert "no quantum-vulnerable cryptography found" not in out
    assert "NOT CERTIFIED" in out
    assert cli.main(["pq-scan", str(tmp_path), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["clean"] is False


def test_a_clean_scan_still_prints_the_clean_sentence(tmp_path, capsys):
    (tmp_path / "a.txt").write_text("hello\n")
    assert cli.main(["pq-scan", str(tmp_path), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["clean"] is True
    assert cli.main(["pq-scan", str(tmp_path)]) == 0
    assert "no quantum-vulnerable cryptography found" in capsys.readouterr().out


# --- N8 / N10 -------------------------------------------------------------------------------------
@pytest.mark.parametrize(("path", "rel"), [
    ("/r/docs/example.conf:1", "doc"), ("/r/doc/nginx.conf:1", "doc"), ("/r/examples/nginx.conf:1", "doc"),
    ("/r/etc/nginx.conf:1", "settings"), ("/r/tests/nginx.conf:1", "test"),
])
def test_a_settings_example_in_a_documents_folder_is_a_mention(path, rel):
    assert engine.finding_relevance(path, "TLS: kRSA in ssl_ciphers") == rel


@pytest.mark.parametrize("line", ["MACs none", "Ciphers none"])
def test_none_is_not_neutral(tmp_path, line):
    got, _ = _scan(tmp_path, "sshd_config", line + "\n")
    assert [g[0] for g in got] == [W]


# --- N9: only the signature of an attestation is left out of the digest ---------------------------
def test_only_an_attestation_signature_is_left_out_of_the_digest(tree):
    src, sec = tree
    assert cli.main(["attest", str(src), "--secret", str(sec), "-o", str(src / "attestation.json")]) == 0
    (src / "attestation.cbom.json.sig").write_bytes(b"planted")      # no tool output has this name
    own = ownreports.own_report_files(str(src))
    skip = ownreports.digest_skip_paths(own)
    assert str(src.resolve() / "attestation.json.sig") in skip
    assert str(src.resolve() / "attestation.cbom.json.sig") not in skip
    assert engine.scope_digest(str(src), skip=skip)[0] == 2          # a.py + the planted .sig


@pytest.mark.parametrize("counts", [{"not json": 1}, {'["a", "b"]': 1}, {'["a", "b", 3]': 1}, {'{"a": 1}': 1}])
def test_a_baseline_shape_with_a_key_that_is_not_a_finding_key_is_scanned(tmp_path, counts):
    (tmp_path / "asclepius-baseline.json").write_text(json.dumps({"baseline_counts": counts}))
    assert ownreports.own_report_files(str(tmp_path)) == []


def test_a_blocked_scan_with_an_archive_prints_the_archive_note(tmp_path, capsys):
    (tmp_path / "sshd_config").write_text("KexAlgorithms brand-new-kex@example.org\n")
    (tmp_path / "lib.whl").write_bytes(b"PK")
    assert cli.main(["pq-scan", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "NOT CERTIFIED" in out and "archive(s)" in out


def test_the_most_common_nginx_setting_fails_a_gate(tmp_path):
    (tmp_path / "nginx.conf").write_text("ssl_ciphers HIGH:!aNULL:!MD5;\n")
    assert cli.main(["pq-scan", str(tmp_path), "--fail-on-vulnerable"]) == 1
    pol = tmp_path / "p.yml"
    pol.write_text("fail_on: high\n")
    assert cli.main(["pq-scan", str(tmp_path), "--policy", str(pol)]) == 1


def test_the_migration_plan_folder_is_own_output_but_not_by_name_alone(tree, capsys):
    src, _ = tree
    out = src / "asclepius-migration"
    assert cli.main(["migrate", str(src), "-o", str(out)]) == 0
    files, result = _only_a_py(src, capsys)
    assert files == {"a.py"}
    skipped = {p.split(str(src) + "/")[1] for p in ownreports.own_report_files(str(src), cli._own_assets())}
    assert {"asclepius-migration/MIGRATION_PLAN.md", "asclepius-migration/scaffold/DEPENDENCIES.md"} <= skipped
    plan = out / "MIGRATION_PLAN.md"
    plan.write_text("# My notes\nWe use rsa.generate_private_key(65537, 2048) here.\n")     # name only
    assert "asclepius-migration/MIGRATION_PLAN.md" in _only_a_py(src, capsys)[0]
    assert cli.main(["migrate", str(src), "-o", str(out), "--force"]) == 0
    plan.write_text(plan.read_text() + "\n-----BEGIN RSA PRIVATE KEY-----\nMIIE\n")         # key material
    assert str(plan.resolve()) not in ownreports.own_report_files(str(src), cli._own_assets())
    (out / "scaffold" / "DEPENDENCIES.md").write_text("# Dependencies to add\n\nrsa.generate_private_key()\n")
    assert not any(p.endswith("DEPENDENCIES.md") for p in ownreports.own_report_files(str(src), cli._own_assets()))
    (src / "DEPENDENCIES.md").write_text("# Dependencies to add\n")                           # not in scaffold/
    assert str((src / "DEPENDENCIES.md").resolve()) not in ownreports.own_report_files(str(src))


def test_a_file_with_a_jwk_member_is_never_own_output(tmp_path):
    # the key-material guard runs before the schema: no shape can carry a JWK
    (tmp_path / "MIGRATION_PLAN.md").write_text(
        '# PQC Migration Plan — x\nGenerated by asclepius 0.2.0\n{"kty": "RSA", "d": "secret"}\n')
    assert ownreports.own_report_files(str(tmp_path)) == []
