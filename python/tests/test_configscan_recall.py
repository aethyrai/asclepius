"""Recall of the settings reader.

The reader must not let a tree of classical settings read as quantum ready: it reads templates and
backups and many directives, joins continuation lines, and an algorithm name that it does not know
BLOCKS a readiness claim.
"""
import json

import pytest

from asclepius import cli, configscan, engine, packs, report

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))


def _scan(tmp_path, name, text):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    cs = configscan.scan_configs_detailed(PACK, [str(tmp_path)])
    return sorted((f.category.split("-")[1], f.detail) for f in cs.findings), cs


V, W, S = "vulnerable", "weakened", "safe"


# --- H1/H2/H3: files ------------------------------------------------------------------------------
@pytest.mark.parametrize("name", [
    "sshd_config.j2", "sshd_config.bak", "sshd_config.erb", "templates/sshd_config.tmpl",
    "ssh_config.orig", "etc/ssh/sshd_config.d/10-x.conf.j2", "my_sshd_config", "SSHD_CONFIG",
])
def test_ssh_templates_and_backups_are_read(tmp_path, name):
    got, _ = _scan(tmp_path, name, "KexAlgorithms diffie-hellman-group1-sha1\n")
    assert got == [(V, "SSH: diffie-hellman-group1-sha1 in KexAlgorithms")]


@pytest.mark.parametrize("name", [
    "nginx.conf.j2", "default.conf.template", "site.conf.bak", "sites-available/example",
    "sites-enabled/example.com", "conf.d/tls", "nginx.conf.erb",
])
def test_tls_templates_backups_and_site_files_are_read(tmp_path, name):
    got, _ = _scan(tmp_path, name, "ssl_ciphers ECDHE-RSA-AES128-SHA;\n")
    assert got == [(V, "TLS: ECDHE-RSA-AES128-SHA in ssl_ciphers")]


def test_an_unrelated_file_is_still_not_read(tmp_path):
    assert _scan(tmp_path, "notes.txt", "ssl_ciphers ECDHE-RSA-AES128-SHA;\n")[0] == []


# --- H3: directives -------------------------------------------------------------------------------
@pytest.mark.parametrize(("name", "text", "expected"), [
    ("nginx.conf", "proxy_ssl_ciphers ECDHE-RSA-AES128-SHA;\nproxy_ssl_protocols TLSv1;\n",
     [(V, "TLS: ECDHE-RSA-AES128-SHA in proxy_ssl_ciphers"), (W, "TLS: TLSv1 in proxy_ssl_protocols")]),
    ("nginx.conf", "grpc_ssl_ciphers kRSA;\nuwsgi_ssl_protocols TLSv1.1;\n",
     [(V, "TLS: kRSA in grpc_ssl_ciphers"), (W, "TLS: TLSv1.1 in uwsgi_ssl_protocols")]),
    ("nginx.conf", "ssl_dhparam /etc/dh.pem;\n", [(V, "TLS: finite-field DH parameters in ssl_dhparam")]),
    ("nginx.conf", "ssl_conf_command Groups X25519;\nssl_conf_command Options PrioritizeChaCha;\n",
     [(V, "TLS: X25519 in ssl_conf_command Groups")]),
    ("ssl.conf", "SSLProxyCipherSuite kRSA\nSSLProxyProtocol all\n",
     [(V, "TLS: kRSA in SSLProxyCipherSuite"),
      (W, "TLS: all (includes TLSv1 and TLSv1.1) in SSLProxyProtocol")]),
    ("ssl.conf", "SSLOpenSSLConfCmd ECDHParameters secp384r1\nSSLOpenSSLConfCmd DHParameters dh.pem\n"
                 "SSLOpenSSLConfCmd SignatureAlgorithms RSA+SHA256:ECDSA+SHA384\n"
                 "SSLOpenSSLConfCmd Protocol -ALL,TLSv1\n",
     [(V, "TLS: ECDSA in SSLOpenSSLConfCmd SignatureAlgorithms"),
      (V, "TLS: RSA in SSLOpenSSLConfCmd SignatureAlgorithms"),
      (V, "TLS: finite-field DH parameters in SSLOpenSSLConfCmd DHParameters"),
      (V, "TLS: secp384r1 in SSLOpenSSLConfCmd ECDHParameters"),
      (W, "TLS: TLSv1 in SSLOpenSSLConfCmd Protocol")]),
    ("haproxy.cfg", "bind :443 ssl force-tlsv10 sigalgs RSA+SHA256\nbind :444 ssl force-sslv3\n"
                    "ssl-default-bind-options ssl-max-ver TLSv1.1 force-tlsv11\n"
                    "ssl-default-bind-sigalgs ecdsa_secp256r1_sha256:mldsa65\n"
                    "ssl-default-bind-client-sigalgs rsa_pss_rsae_sha256\n",
     # ML-DSA exists in TLS 1.3 only, and this file forces older versions: not negotiated
     [(V, "TLS: mldsa65 in ssl-default-bind-sigalgs — cannot be negotiated: TLS 1.3 is not enabled "
          "(force-tlsv10, line 1)"),
      (V, "TLS: RSA in sigalgs"), (V, "TLS: ecdsa_secp256r1_sha256 in ssl-default-bind-sigalgs"),
      (V, "TLS: rsa_pss_rsae_sha256 in ssl-default-bind-client-sigalgs"),
      (W, "TLS: SSLv3 in force-sslv3"), (W, "TLS: TLSv1.0 in force-tlsv10"),
      (W, "TLS: TLSv1.1 in force-tlsv11"), (W, "TLS: TLSv1.1 in ssl-max-ver")]),
    ("openssl.cnf", "SignatureAlgorithms = RSA+SHA256\nMaxProtocol = TLSv1.1\n",
     [(V, "TLS: RSA in SignatureAlgorithms"), (W, "TLS: TLSv1.1 in MaxProtocol")]),
    ("sshd_config", "CASignatureAlgorithms ssh-rsa\nHostbasedAcceptedAlgorithms ssh-ed25519\n"
                    "HostbasedAcceptedKeyTypes ssh-dss\nGSSAPIKexAlgorithms gss-group14-sha256-\n"
                    "HostKey /etc/ssh/ssh_host_rsa_key\nHostKey /etc/ssh/ssh_host_ed25519_key\n"
                    "HostKey /etc/ssh/custom_key\n",
     [(V, "SSH: gss-group14-sha256- in GSSAPIKexAlgorithms"), (V, "SSH: ssh-dss in HostbasedAcceptedKeyTypes"),
      (V, "SSH: ssh-ed25519 in HostKey"), (V, "SSH: ssh-ed25519 in HostbasedAcceptedAlgorithms"),
      (V, "SSH: ssh-rsa in CASignatureAlgorithms"), (V, "SSH: ssh-rsa in HostKey")]),
    ("dovecot.conf", "ssl_cipher_list = ECDHE-RSA-AES256-GCM-SHA384\nssl_min_protocol = TLSv1\n"
                     "ssl_curve_list = X25519MLKEM768:P-256\nssl_dh = </etc/dovecot/dh.pem\n",
     [(S, "TLS: X25519MLKEM768 in ssl_curve_list"), (V, "TLS: ECDHE-RSA-AES256-GCM-SHA384 in ssl_cipher_list"),
      (V, "TLS: P-256 in ssl_curve_list"), (V, "TLS: finite-field DH parameters in ssl_dh"),
      (W, "TLS: TLSv1 in ssl_min_protocol")]),
    ("main.cf", "tls_high_cipherlist = ECDHE-RSA-AES256-SHA\n"
                "smtpd_tls_mandatory_protocols = !SSLv2, !SSLv3, TLSv1, >=TLSv1.1\n"
                "smtpd_tls_protocols = >=TLSv1.2\n",
     [(V, "TLS: ECDHE-RSA-AES256-SHA in tls_high_cipherlist"),
      (W, "TLS: TLSv1 in smtpd_tls_mandatory_protocols"),
      (W, "TLS: TLSv1.1 in smtpd_tls_mandatory_protocols")]),
])
def test_directives_the_review_found_unread(tmp_path, name, text, expected):
    got, cs = _scan(tmp_path, name, text)
    assert got == sorted(expected)
    assert cs.names == []


def test_the_review_tree_is_not_quantum_ready(tmp_path, capsys):
    """H1: the exact tree from the review. Before: 'no quantum-vulnerable cryptography', exit 0."""
    m = tmp_path / "m"
    m.mkdir()
    (m / "dovecot.conf").write_text("ssl_cipher_list = ECDHE-RSA-AES256-GCM-SHA384\nssl_min_protocol = TLSv1\n")
    (m / "main.cf").write_text("tls_high_cipherlist = ECDHE-RSA-AES256-SHA\n")
    (m / "nginx.conf").write_text("proxy_ssl_ciphers ECDHE-RSA-AES128-SHA;\nproxy_ssl_protocols TLSv1;\n"
                                  "ssl_dhparam /etc/dh.pem;\n")
    (m / "sshd_config").write_text("KexAlgorithms curve448-sha512\nCASignatureAlgorithms ssh-rsa\n")
    (m / "sshd_config.j2").write_text("KexAlgorithms diffie-hellman-group1-sha1\nHostKeyAlgorithms ssh-rsa\n")
    assert cli.main(["pq-scan", str(m), "--fail-on-vulnerable", "--format", "json"]) == 1
    found = json.loads(capsys.readouterr().out)["findings"]
    files = {f["location"].rsplit("/", 1)[1].split(":")[0] for f in found if f["category"] == "quantum-vulnerable"}
    assert files == {"dovecot.conf", "main.cf", "nginx.conf", "sshd_config", "sshd_config.j2"}
    assert cli._attestation_dict(PACK, str(m), None, None)["quantum_ready"] is False


# --- H4: an unknown name blocks -------------------------------------------------------------------
def _unknown_tree(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "sshd_config").write_text("KexAlgorithms brand-new-kex@example.org\n")
    return src


def test_an_unclassified_name_blocks_quantum_ready(tmp_path):
    att = cli._attestation_dict(PACK, str(_unknown_tree(tmp_path)), None, None)
    assert att["summary"]["quantum_vulnerable"] == 0 and att["quantum_ready"] is False
    assert "unclassified" in att["readiness_criterion"]


def test_an_unclassified_name_is_exit_2_under_a_gate_and_exit_0_in_advisory_mode(tmp_path, capsys):
    src = _unknown_tree(tmp_path)
    assert cli.main(["pq-scan", str(src), "--fail-on-vulnerable"]) == 2
    assert "cannot certify" in capsys.readouterr().err
    assert cli.main(["pq-scan", str(src)]) == 0


def test_a_tree_with_only_known_safe_settings_is_ready(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "sshd_config").write_text("KexAlgorithms mlkem768x25519-sha256\nCiphers aes256-ctr\n")
    assert cli._attestation_dict(PACK, str(src), None, None)["quantum_ready"] is True


@pytest.mark.parametrize(("name", "text"), [
    ("sshd_config", "KexAlgorithms curve448-sha512\n"),
    ("openssl.cnf", "Groups = curve448:sect571r1:secp256k1:brainpoolP256r1\n"),
])
def test_more_classical_names_are_classified_vulnerable(tmp_path, name, text):
    got, cs = _scan(tmp_path, name, text)
    assert got and all(cat == V for cat, _d in got) and cs.names == []


# --- M1: no duplicates ----------------------------------------------------------------------------
def test_a_repeated_name_on_one_line_is_one_finding(tmp_path):
    got, _ = _scan(tmp_path, "nginx.conf",
                   "ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;\n")
    assert got == [(V, "TLS: ECDHE in ssl_ciphers"), (V, "TLS: ECDHE-RSA-AES256-GCM-SHA384 in ssl_ciphers")]
    got, _ = _scan(tmp_path / "b", "sshd_config", "KexAlgorithms curve25519-sha256,curve25519-sha256\n")
    assert got == [(V, "SSH: curve25519-sha256 in KexAlgorithms")]


# --- M2: continuation lines -----------------------------------------------------------------------
def test_an_nginx_value_over_several_lines_is_joined(tmp_path):
    got, cs = _scan(tmp_path, "nginx.conf",
                    "ssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:\n    DHE-RSA-AES256-SHA';\nssl_protocols TLSv1;\n")
    assert got == [(V, "TLS: DHE-RSA-AES256-SHA in ssl_ciphers"),
                   (V, "TLS: ECDHE-ECDSA-AES128-GCM-SHA256 in ssl_ciphers"), (W, "TLS: TLSv1 in ssl_protocols")]
    assert cs.names == []
    f = [x for x in cs.findings if "DHE-RSA" in x.detail][0]
    assert f.location.endswith("nginx.conf:1")                    # reported at the directive's line
    assert {loc.rsplit(":", 1)[1] for loc in cs.owned} == {"1", "2", "3"}


def test_a_backslash_continuation_is_joined(tmp_path):
    got, cs = _scan(tmp_path, "ssl.conf", "SSLCipherSuite kRSA:\\\n    ECDHE-RSA-AES256-SHA\n")
    assert got == [(V, "TLS: ECDHE-RSA-AES256-SHA in SSLCipherSuite"), (V, "TLS: kRSA in SSLCipherSuite")]
    assert cs.names == []


def test_two_nginx_directives_on_one_line(tmp_path):
    got, _ = _scan(tmp_path, "nginx.conf", "ssl_protocols TLSv1.2; ssl_ciphers kRSA;\n")
    assert got == [(V, "TLS: kRSA in ssl_ciphers")]


def test_an_unterminated_nginx_value_stops_at_the_join_limit(tmp_path):
    text = "ssl_ciphers kRSA\n" + "x\n" * 200 + "ssl_protocols TLSv1;\n"
    got, _ = _scan(tmp_path, "nginx.conf", text)
    assert (W, "TLS: TLSv1 in ssl_protocols") in got and (V, "TLS: kRSA in ssl_ciphers") in got


# --- M3: noise, and where a name came from --------------------------------------------------------
def test_common_values_and_unrelated_keys_are_not_unclassified(tmp_path):
    _, cs = _scan(tmp_path, "nginx.conf", "ssl_ecdh_curve auto;\n")
    assert cs.names == [] and cs.findings == []
    _, cs = _scan(tmp_path / "b", "app.cfg", "groups = admin,users\ncurves = bezier\nCipherString = x\n")
    assert cs.names == [] and cs.findings == [] and cs.owned == set()


def test_openssl_keys_are_read_in_openssl_files_only(tmp_path):
    got, _ = _scan(tmp_path, "etc/ssl/openssl.cnf", "Groups = X25519\n")
    assert got == [(V, "TLS: X25519 in Groups")]
    got, _ = _scan(tmp_path / "b", "openssl-fips.conf", "Curves = prime256v1\n")
    assert got == [(V, "TLS: prime256v1 in Curves")]


def test_an_unclassified_name_says_where_it_is(tmp_path, capsys):
    src = _unknown_tree(tmp_path)
    cs = configscan.scan_configs_detailed(PACK, [str(src)])
    loc = str(src.resolve() / "sshd_config") + ":1"
    assert cs.unknown == {"brand-new-kex@example.org": loc}
    assert cli.main(["pq-scan", str(src), "--format", "json"]) == 0
    scope = json.loads(capsys.readouterr().out)["coverage"]
    assert scope["unclassified_config_algorithms"] == {
        "count": 1, "sample": ["brand-new-kex@example.org"], "where": {"brand-new-kex@example.org": loc}}
    assert cli.main(["pq-scan", str(src)]) == 0
    assert f"brand-new-kex@example.org ({loc})" in capsys.readouterr().out


# --- M4: nothing is dropped silently --------------------------------------------------------------
def test_caps_and_skips_are_counted_and_block_readiness(tmp_path, monkeypatch, capsys):
    src = tmp_path / "src"
    src.mkdir()
    long = "KexAlgorithms " + "curve25519-sha256," * (engine._MAX_LINE // 10)
    (src / "sshd_config").write_text(long + "\nMACs hmac-sha1,hmac-md5\n")
    monkeypatch.setattr(configscan, "_MAX_FINDINGS", 1)
    cs = configscan.scan_configs_detailed(PACK, [str(src)])
    assert (cs.skipped_long_lines, cs.truncated, len(cs.findings)) == (1, True, 1)
    assert cli.main(["pq-scan", str(src), "--format", "json"]) == 0
    settings = json.loads(capsys.readouterr().out)["coverage"]["settings"]
    assert settings["skipped_long_lines"] == 1 and settings["truncated"] is True
    att = cli._attestation_dict(PACK, str(src), None, None)
    assert att["quantum_ready"] is False
    assert att["coverage"]["settings"]["skipped_long_lines"] == 1
    assert cli.main(["pq-scan", str(src), "--fail-on-vulnerable"]) in (1, 2)


def test_a_settings_file_the_reader_cannot_read_is_counted(tmp_path, monkeypatch):
    (tmp_path / "sshd_config").write_text("KexAlgorithms curve25519-sha256\n")
    monkeypatch.setattr(engine, "_read_text_capped", lambda _p: None)
    cs = configscan.scan_configs_detailed(PACK, [str(tmp_path)])
    assert (cs.skipped_files, cs.files_read, cs.findings) == (1, 0, [])
    assert cs.blocks_readiness


def test_the_unknown_cap_is_disclosed(tmp_path, monkeypatch):
    monkeypatch.setattr(configscan, "_MAX_UNKNOWN", 2)
    (tmp_path / "sshd_config").write_text("KexAlgorithms new-a,new-b,new-c\n")
    cs = configscan.scan_configs_detailed(PACK, [str(tmp_path)])
    assert len(cs.names) == 2 and cs.truncated


# --- M5: every output carries the scope and the pack ----------------------------------------------
def test_sarif_and_cbom_carry_the_pack_and_the_unclassified_names(tmp_path, capsys):
    src = _unknown_tree(tmp_path)
    sha = "sha256:" + packs.pack_sha256(PACK.source_path)
    assert cli.main(["pq-scan", str(src), "--format", "sarif"]) == 0
    cap = capsys.readouterr()
    props = json.loads(cap.out)["runs"][0]["properties"]
    assert props["asclepius:pack-sha256"] == sha and props["asclepius:pack-id"] == "pq-readiness"
    assert "brand-new-kex@example.org" in props["asclepius:unclassified-config-algorithms"]
    assert "not in the rule pack" in cap.err
    assert cli.main(["pq-scan", str(src), "--format", "cbom"]) == 0
    cap = capsys.readouterr()
    meta = {p["name"]: p["value"] for p in json.loads(cap.out)["metadata"]["properties"]}
    assert meta["asclepius:pack-sha256"] == sha
    assert "brand-new-kex@example.org" in meta["asclepius:unclassified-config-algorithms"]
    assert "not in the rule pack" in cap.err


def test_dashboard_results_and_migrate_disclose_unclassified_names(tmp_path, capsys):
    src = _unknown_tree(tmp_path)
    res = cli._scan_result_json(PACK, str(src))
    assert res["coverage"]["unclassified_config_algorithms"]["count"] == 1
    assert cli.main(["migrate", str(src), "-o", str(tmp_path / "out")]) == 0
    assert "not in the rule pack" in capsys.readouterr().err


def test_cbom_component_name_for_a_settings_finding_is_the_algorithm(tmp_path):
    (tmp_path / "nginx.conf").write_text("ssl_ciphers kRSA;\n")
    found, _ = configscan.scan_configs(PACK, [str(tmp_path)])
    names = [c["name"] for c in json.loads(report.format_cbom(found))["components"]]
    assert names == ["kRSA (TLS setting)"]


# --- M6: the coverage says what ran ---------------------------------------------------------------
def test_coverage_does_not_claim_a_settings_scan_that_did_not_run(tmp_path):
    src = _unknown_tree(tmp_path)
    notable = packs.from_dict({"id": "x", "name": "x", "crypto_indicators": [
        {"id": "r", "name": "R", "patterns": ["zzz"]}]})
    cov = cli._attestation_dict(notable, str(src), None, None)["coverage"]
    assert "SSH/TLS settings" not in cov["scans"]
    assert cov["settings"]["scanned"] is False
    cov = cli._attestation_dict(PACK, str(src), None, None)["coverage"]
    assert "SSH/TLS settings" in cov["scans"] and cov["settings"]["scanned"] is True
    assert cov["settings"]["files_read"] == 1


# --- M7: a settings finding is actionable ---------------------------------------------------------
def test_a_settings_finding_is_actionable_for_migrate(tmp_path, capsys):
    src = tmp_path / "etc"
    src.mkdir()
    (src / "sshd_config").write_text("KexAlgorithms curve25519-sha256\n")
    (src / "nginx.conf").write_text("ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\n")
    assert engine.finding_relevance(str(src / "nginx.conf") + ":1", "TLS: x in ssl_ciphers") == "settings"
    assert engine.finding_relevance(str(src / "nginx.conf") + ":1") == "config"
    assert engine.finding_relevance("/r/tests/nginx.conf:1", "TLS: x in ssl_ciphers") == "test"
    out = tmp_path / "out"
    assert cli.main(["migrate", str(src), "-o", str(out)]) == 0
    plan = (out / "MIGRATION_PLAN.md").read_text()
    assert "sshd_config:1" in plan and "nginx.conf:1" in plan
    assert "2 actionable finding(s)" in capsys.readouterr().err


def test_json_output_marks_a_settings_finding_as_settings(tmp_path, capsys):
    (tmp_path / "nginx.conf").write_text("ssl_ciphers kRSA;\n")
    assert cli.main(["pq-scan", str(tmp_path), "--format", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["findings"][0]["relevance"] == "settings"
    assert "ABSENT" in out["coverage"]["settings_note"] and out["coverage"]["settings"]["files_read"] == 1


# --- low ------------------------------------------------------------------------------------------
@pytest.mark.parametrize(("family", "name", "status"), [
    ("tls", "TLS_AES_128_GCM_SHA256", "weakened"), ("tls", "TLS_AES_256_GCM_SHA384", "neutral"),
    ("tls", "RC4-SHA", "vulnerable"), ("tls", "RC4-MD5", "vulnerable"), ("ssh", "umac-64@openssh.com", "weakened"),
])
def test_classification_is_consistent(family, name, status):
    assert configscan._classify(PACK.config_algorithms[family], name) == status


def test_pack_published_date_moved_with_the_rule_change():
    assert PACK.published >= "2026-12-07"


def test_an_unreadable_settings_file_is_in_the_scope_and_the_notes(tmp_path, monkeypatch, capsys):
    (tmp_path / "sshd_config").write_text("KexAlgorithms curve25519-sha256\n")
    real = engine._read_text_capped
    monkeypatch.setattr(engine, "_read_text_capped",
                        lambda p: None if p.endswith("sshd_config") else real(p))
    assert cli.main(["pq-scan", str(tmp_path), "--format", "json"]) == 0
    cap = capsys.readouterr()
    assert json.loads(cap.out)["coverage"]["settings"]["unreadable_files"] == 1
    assert "1 settings file(s) could not be read" in cap.err


def test_a_symlinked_settings_file_is_read_where_it_lives(tmp_path):
    avail = tmp_path / "sites-available"
    enabled = tmp_path / "sites-enabled"
    avail.mkdir()
    enabled.mkdir()
    (avail / "site").write_text("ssl_ciphers kRSA;\n")
    (enabled / "site").symlink_to(avail / "site")
    cs = configscan.scan_configs_detailed(PACK, [str(tmp_path)])
    assert [f.location for f in cs.findings] == [str(avail.resolve() / "site") + ":1"]
    assert (cs.files_read, cs.skipped_files) == (1, 0)
