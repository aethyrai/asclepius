"""Reader for SSH and TLS settings: one finding per algorithm NAME in a known directive.

The lists of names live in the pack (`config_algorithms`); the parse rules live in configscan.py.
"""
import json
from pathlib import Path

import pytest

from asclepius import cli, configscan, engine, packs

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
FIXTURES = Path(__file__).parent / "fixtures" / "configs"


def _scan(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    found, unknown = configscan.scan_configs(PACK, [str(tmp_path)])
    return {(f.category, f.detail, f.location.rsplit(":", 1)[1]) for f in found}, unknown


def test_sshd_kex_list_gives_one_finding_per_algorithm(tmp_path):
    got, unknown = _scan(tmp_path, "sshd_config",
                         "# comment\nKexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,"
                         "diffie-hellman-group14-sha256\n")
    assert got == {
        ("quantum-safe", "SSH: sntrup761x25519-sha512@openssh.com in KexAlgorithms", "2"),
        ("quantum-vulnerable", "SSH: curve25519-sha256 in KexAlgorithms", "2"),
        ("quantum-vulnerable", "SSH: diffie-hellman-group14-sha256 in KexAlgorithms", "2"),
    } and unknown == []


def test_sshd_removal_list_gives_no_finding(tmp_path):
    assert _scan(tmp_path, "sshd_config", "HostKeyAlgorithms -ssh-rsa\n") == (set(), [])


@pytest.mark.parametrize("prefix", ["+", "^"])
def test_sshd_added_names_are_classified(tmp_path, prefix):
    got, _ = _scan(tmp_path, "ssh_config", f"HostKeyAlgorithms={prefix}ssh-rsa\n")
    assert got == {("quantum-vulnerable", "SSH: ssh-rsa in HostKeyAlgorithms", "1")}


def test_ssh_directive_in_an_unrelated_file_is_not_read(tmp_path):
    assert _scan(tmp_path, "notes.conf", "KexAlgorithms curve25519-sha256\n") == (set(), [])


def test_nginx_protocols_and_ciphers(tmp_path):
    got, _ = _scan(tmp_path, "nginx.conf",
                   "ssl_protocols TLSv1 TLSv1.2;\nssl_ciphers 'ECDHE-RSA-AES256-GCM-SHA384:!RC4';\n"
                   "ssl_ecdh_curve X25519MLKEM768:prime256v1;\n")
    assert got == {
        ("quantum-weakened", "TLS: TLSv1 in ssl_protocols", "1"),
        ("quantum-vulnerable", "TLS: ECDHE-RSA-AES256-GCM-SHA384 in ssl_ciphers", "2"),
        # ssl_protocols has no TLSv1.3, and ML-KEM groups exist in TLS 1.3 only
        ("quantum-vulnerable", "TLS: X25519MLKEM768 in ssl_ecdh_curve — cannot be negotiated: "
                               "TLS 1.3 is not enabled (ssl_protocols, line 1)", "3"),
        ("quantum-vulnerable", "TLS: prime256v1 in ssl_ecdh_curve", "3"),
    }


def test_apache_all_without_exclusions_is_low_confidence(tmp_path):
    (tmp_path / "ssl.conf").write_text("SSLProtocol all -SSLv3 -TLSv1\n")
    found, _ = configscan.scan_configs(PACK, [str(tmp_path)])
    assert [(f.category, f.detail, f.confidence) for f in found] == [
        ("quantum-weakened", "TLS: all (includes TLSv1 and TLSv1.1) in SSLProtocol", "low")]


def test_apache_all_with_both_exclusions_gives_no_finding(tmp_path):
    assert _scan(tmp_path, "ssl.conf", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n") == (set(), [])


def test_apache_explicit_protocols(tmp_path):
    got, _ = _scan(tmp_path, "ssl.conf", "sslprotocol -all +TLSv1 +TLSv1.2\n")
    assert got == {("quantum-weakened", "TLS: TLSv1 in SSLProtocol", "1")}


def test_haproxy_min_ver(tmp_path):
    got, _ = _scan(tmp_path, "haproxy.cfg", "global\n  ssl-default-bind-options ssl-min-ver TLSv1.0\n")
    assert got == {("quantum-weakened", "TLS: TLSv1.0 in ssl-min-ver", "2")}


def test_openssl_cnf_minprotocol_and_groups(tmp_path):
    got, _ = _scan(tmp_path, "openssl.cnf", "MinProtocol = TLSv1\nGroups = X25519MLKEM768:X25519\n")
    assert got == {
        ("quantum-weakened", "TLS: TLSv1 in MinProtocol", "1"),
        ("quantum-safe", "TLS: X25519MLKEM768 in Groups", "2"),
        ("quantum-vulnerable", "TLS: X25519 in Groups", "2"),
    }


def test_unknown_name_is_reported_not_dropped(tmp_path):
    got, unknown = _scan(tmp_path, "sshd_config", "KexAlgorithms brand-new-kex@example.org\n")
    assert got == set() and unknown == ["brand-new-kex@example.org"]


def test_unknown_tls_names_are_sorted_and_unique(tmp_path):
    _, unknown = _scan(tmp_path, "nginx.conf", "ssl_ciphers ZZZ-NEW:AAA-NEW:ZZZ-NEW;\nssl_protocols QUICv9;\n")
    assert unknown == ["AAA-NEW", "QUICv9", "ZZZ-NEW"]


def test_absent_directive_gives_no_finding(tmp_path):
    assert _scan(tmp_path, "sshd_config", "Port 22\nPermitRootLogin no\n") == (set(), [])


def test_suppressed_line_gives_no_finding(tmp_path):
    assert _scan(tmp_path, "sshd_config", "KexAlgorithms curve25519-sha256  # pq-allow: legacy peer\n")[0] == set()


def test_all_findings_are_high_confidence_and_carry_the_target(tmp_path):
    (tmp_path / "sshd_config").write_text("KexAlgorithms curve25519-sha256\n")
    found, _ = configscan.scan_configs(PACK, [str(tmp_path)], target="host")
    assert [(f.confidence, f.target) for f in found] == [("high", "host")]
    assert found[0].location == str(tmp_path.resolve() / "sshd_config") + ":1"


@pytest.mark.parametrize("text", [
    "KexAlgorithms\tcurve25519-sha256\r\n",            # tab and CRLF
    'Ciphers "aes256-ctr"  # trailing comment\n',
    "Match User x\n    KexAlgorithms curve25519-sha256\n",
    "KexAlgorithms " + "a," * 600_000 + "\n",           # line over 1 MiB
    "KexAlgorithms\n",                                  # directive with no value
    "KexAlgorithms ,,,\n",
])
def test_odd_input_does_not_crash(tmp_path, text):
    got, _ = _scan(tmp_path, "sshd_config", text)
    assert all(cat.startswith("quantum-") for cat, _d, _l in got)


def test_tab_and_crlf_still_parse(tmp_path):
    got, _ = _scan(tmp_path, "sshd_config", "KexAlgorithms\tcurve25519-sha256\r\n")
    assert got == {("quantum-vulnerable", "SSH: curve25519-sha256 in KexAlgorithms", "1")}


def test_a_line_over_the_engine_limit_is_skipped(tmp_path):
    long = "KexAlgorithms " + "curve25519-sha256," * (engine._MAX_LINE // 10)
    assert _scan(tmp_path, "sshd_config", long + "\nMACs hmac-sha1\n")[0] == {
        ("quantum-weakened", "SSH: hmac-sha1 in MACs", "2")}


def test_non_utf8_bytes_do_not_crash(tmp_path):
    (tmp_path / "sshd_config").write_bytes(b"KexAlgorithms \xff\xfe,curve25519-sha256\n")
    found, _ = configscan.scan_configs(PACK, [str(tmp_path)])
    assert [f.detail for f in found] == ["SSH: curve25519-sha256 in KexAlgorithms"]


def test_excluded_directories_are_not_read(tmp_path):
    nm = tmp_path / "node_modules" / "x"
    nm.mkdir(parents=True)
    (nm / "sshd_config").write_text("KexAlgorithms curve25519-sha256\n")
    assert configscan.scan_configs(PACK, [str(tmp_path)]) == ([], [])


def test_a_pack_without_the_table_and_a_missing_root_give_nothing(tmp_path):
    (tmp_path / "sshd_config").write_text("KexAlgorithms curve25519-sha256\n")
    bare = packs.from_dict({"id": "x", "name": "x"})
    assert configscan.scan_configs(bare, [str(tmp_path)]) == ([], [])
    assert configscan.scan_configs(PACK, [str(tmp_path / "nope")]) == ([], [])


@pytest.mark.parametrize("server", ["openssh", "nginx", "apache", "haproxy", "openssl"])
def test_fixture_precision(server):
    root = FIXTURES / server
    expected = {tuple(x) for x in json.loads((root / "expected.json").read_text())}
    found, unknown = configscan.scan_configs(PACK, [str(root)])
    got = {(f.category, f.detail, Path(f.location.rsplit(":", 1)[0]).name + ":" + f.location.rsplit(":", 1)[1])
           for f in found}
    assert got == expected
    assert unknown == []


def test_pq_scan_includes_config_findings_and_scope_note(tmp_path, capsys):
    (tmp_path / "sshd_config").write_text("KexAlgorithms curve25519-sha256,brand-new-kex@example.org\n")
    assert cli.main(["pq-scan", str(tmp_path), "--format", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert [f["detail"] for f in out["findings"]] == ["SSH: curve25519-sha256 in KexAlgorithms"]
    assert out["findings"][0]["pack_id"] == "pq-readiness"
    unc = out["coverage"]["unclassified_config_algorithms"]
    assert (unc["count"], unc["sample"]) == (1, ["brand-new-kex@example.org"])
    assert cli.main(["pq-scan", str(tmp_path)]) == 0
    text = capsys.readouterr().out
    assert "1 algorithm name(s) in SSH/TLS settings are not in the rule pack" in text
    assert "brand-new-kex@example.org" in text


def test_pq_scan_has_no_scope_note_when_every_name_is_known(tmp_path, capsys):
    (tmp_path / "sshd_config").write_text("KexAlgorithms curve25519-sha256\n")
    assert cli.main(["pq-scan", str(tmp_path), "--format", "json"]) == 0
    # the block is always full (issue #28): a count of zero, not an absent key
    cov = json.loads(capsys.readouterr().out)["coverage"]
    assert cov["unclassified_config_algorithms"] == {"count": 0, "sample": [], "where": {}}
    assert cov["settings"]["files_read"] == 1


def test_a_config_line_is_not_counted_twice(tmp_path, capsys):
    # the source-pattern rules also match "ECDHE"/"ssh-rsa" text: the settings reader owns its lines
    (tmp_path / "nginx.conf").write_text("ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\n")
    (tmp_path / "sshd_config").write_text("HostKeyAlgorithms ssh-rsa\n")
    assert cli.main(["pq-scan", str(tmp_path), "--format", "json"]) == 0
    got = sorted(f["detail"] for f in json.loads(capsys.readouterr().out)["findings"])
    assert got == ["SSH: ssh-rsa in HostKeyAlgorithms", "TLS: ECDHE-RSA-AES256-GCM-SHA384 in ssl_ciphers"]


def test_attestation_discloses_unclassified_names(tmp_path):
    (tmp_path / "sshd_config").write_text("KexAlgorithms brand-new-kex@example.org\n")
    att = cli._attestation_dict(PACK, str(tmp_path), None, None)
    unc = att["coverage"]["unclassified_config_algorithms"]
    assert (unc["count"], unc["sample"]) == (1, ["brand-new-kex@example.org"])
    assert "SSH/TLS settings" in att["coverage"]["scans"]


def test_native_and_python_paths_agree_on_a_tree_with_config_files(tmp_path, monkeypatch):
    for server in ("openssh", "nginx"):
        for f in (FIXTURES / server).iterdir():
            if f.is_file() and f.name != "expected.json":
                (tmp_path / f.name).write_bytes(f.read_bytes())
    (tmp_path / "k.py").write_text("key = rsa.generate_private_key(65537, 2048)\n")

    def keys():
        return sorted((f.category, f.detail, f.location) for f in cli._pq_findings(PACK, str(tmp_path)))

    default = keys()
    monkeypatch.setenv("ASCLEPIUS_NO_NATIVE", "1")
    assert keys() == default and any(d.startswith("SSH:") for _c, d, _l in default)


def _pack_with(table):
    return {"id": "x", "name": "x", "config_algorithms": table}


@pytest.mark.parametrize("table", [
    {"smtp": {"vulnerable": ["x"]}},               # unknown family
    {"ssh": {"broken": ["x"]}},                    # unknown status
    {"ssh": {"vulnerable": "ssh-rsa"}},            # bare string would shred into characters
    {"ssh": ["ssh-rsa"]},                          # family must be a mapping
    ["ssh"],                                       # table must be a mapping
    {"ssh": {"vulnerable": [1]}},
])
def test_schema_rejects_unknown_config_family_or_status(table):
    with pytest.raises(packs.PackError):
        packs.from_dict(_pack_with(table))
    assert packs._structural_errors(_pack_with(table))   # rejected without jsonschema too


def test_pack_loads_the_table_as_tuples():
    p = packs.from_dict(_pack_with({"ssh": {"vulnerable": ["ssh-rsa"], "safe": ["mlkem*"]}}))
    assert p.config_algorithms == {"ssh": {"vulnerable": ("ssh-rsa",), "safe": ("mlkem*",)}}
    assert packs.from_dict({"id": "x", "name": "x"}).config_algorithms == {}


def test_shipped_pack_has_the_three_families_and_no_config_regex_rules():
    assert set(PACK.config_algorithms) == {"ssh", "tls", "tls_protocols"}
    assert not {"ssh-config", "tls-config"} & {r.id for r in PACK.crypto_rules}


def test_safe_wins_over_vulnerable_for_a_hybrid_name():
    # "X25519MLKEM768" also matches the vulnerable pattern "X25519*"-style lists: safe is checked first
    assert configscan._classify(PACK.config_algorithms["tls"], "X25519MLKEM768") == "safe"
    assert configscan._classify(PACK.config_algorithms["ssh"], "SSH-RSA") == "vulnerable"   # case-insensitive
    assert configscan._classify(PACK.config_algorithms["ssh"], "aes256-ctr") == "neutral"
    assert configscan._classify(PACK.config_algorithms["ssh"], "nope") is None


def test_a_commented_out_directive_is_owned_and_gives_no_finding(tmp_path, capsys):
    (tmp_path / "nginx.conf").write_text("# ssl_ciphers RC4-SHA;\n#\n# plain words\n")
    cs = configscan.scan_configs_detailed(PACK, [str(tmp_path)])
    assert (cs.findings, cs.names) == ([], [])
    assert cs.owned == {str(tmp_path.resolve() / "nginx.conf") + ":1"}
    assert cli.main(["pq-scan", str(tmp_path), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["findings"] == []


def test_many_unknown_names_are_capped_and_the_text_note_says_more(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(configscan, "_MAX_UNKNOWN", 12)
    monkeypatch.setattr(configscan, "_MAX_FINDINGS", 1)
    names = ",".join(f"new-kex-{i:02d}" for i in range(20))
    (tmp_path / "sshd_config").write_text(f"KexAlgorithms {names}\nMACs hmac-sha1,hmac-md5\n")
    found, unknown = configscan.scan_configs(PACK, [str(tmp_path)])
    assert len(unknown) == 12 and len(found) == 1
    assert cli.main(["pq-scan", str(tmp_path)]) == 0
    assert "(+2 more)" in capsys.readouterr().out


def test_unreadable_settings_file_is_skipped(tmp_path, monkeypatch):
    (tmp_path / "sshd_config").write_text("KexAlgorithms curve25519-sha256\n")
    monkeypatch.setattr(engine, "_read_text_capped", lambda _p: None)
    assert configscan.scan_configs(PACK, [str(tmp_path)]) == ([], [])


def test_depth_limit_matches_the_crypto_scan(tmp_path, monkeypatch):
    deep = tmp_path / "a" / "b"
    deep.mkdir(parents=True)
    (deep / "sshd_config").write_text("KexAlgorithms curve25519-sha256\n")
    assert len(configscan.scan_configs(PACK, [str(tmp_path)])[0]) == 1
    monkeypatch.setattr(engine, "_CRYPTO_MAX_DEPTH", 1)
    assert configscan.scan_configs(PACK, [str(tmp_path)]) == ([], [])


@pytest.mark.parametrize(("name", "text", "expected"), [
    ("ssl.conf", "SSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384\n", set()),
    ("ssl.conf", "SSLCipherSuite SSL kRSA\n", {("quantum-vulnerable", "TLS: kRSA in SSLCipherSuite", "1")}),
    ("ssl.conf", "SSLCipherSuite TLSv1.3\n", set()),
    ("ssl.conf", "SSLOpenSSLConfCmd\nSSLOpenSSLConfCmd Curves\nSSLProtocol\n", set()),
    ("h.cfg", "bind :443 ssl ciphers ECDHE-RSA-AES256-GCM-SHA384 ciphersuites TLS_AES_256_GCM_SHA384\n",
     {("quantum-vulnerable", "TLS: ECDHE-RSA-AES256-GCM-SHA384 in ciphers", "1")}),
    ("h.cfg", "ssl-default-bind-curves X25519:-P-256\nbind :443 ssl-min-ver\n",
     {("quantum-vulnerable", "TLS: X25519 in ssl-default-bind-curves", "1")}),
    ("o.cnf", "MinProtocol =\nCipherString = +kRSA:@SECLEVEL=1\n",
     {("quantum-vulnerable", "TLS: kRSA in CipherString", "2")}),
    ("n.conf", "ssl_ciphers;\n  \n", set()),
])
def test_tls_directive_edge_cases(tmp_path, name, text, expected):
    assert _scan(tmp_path, name, text) == (expected, [])
