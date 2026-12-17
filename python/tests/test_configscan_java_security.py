"""The settings reader reads the Java security properties file (`java.security`, `*.security`).

`jdk.tls.disabledAlgorithms=SSLv3, RC4` turns RC4 OFF. Before this reader the source patterns saw
the word RC4 and reported a use. A disabled-algorithms list is a removal: no finding. The group,
protocol and cipher-suite properties enable names, and give one finding for each.
"""
from asclepius import cli, configscan, packs

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))


def _scan(tmp_path, text, name="java.security"):
    (tmp_path / name).write_text(text)
    found, unknown = configscan.scan_configs(PACK, [str(tmp_path)])
    return {(f.category, f.detail, f.location.rsplit(":", 1)[1]) for f in found}, unknown


def test_a_disabled_algorithms_list_is_not_a_use(tmp_path):
    text = ("jdk.tls.disabledAlgorithms=SSLv3, TLSv1, TLSv1.1, RC4, DES, MD5withRSA, \\\n"
            "    DH keySize < 1024, EC keySize < 224, 3DES_EDE_CBC, anon, NULL, ECDH\n"
            "jdk.certpath.disabledAlgorithms=MD2, MD5, SHA1 jdkCA & usage TLSServer, RSA keySize < 1024\n"
            "jdk.jar.disabledAlgorithms=MD2, MD5, RSA keySize < 1024, DSA keySize < 1024\n"
            "jdk.tls.legacyAlgorithms=NULL, anon, RC4, DES, 3DES_EDE_CBC\n")
    assert _scan(tmp_path, text) == (set(), [])


def test_the_pattern_scan_does_not_flag_a_disabled_list(tmp_path):
    (tmp_path / "java.security").write_text(
        "jdk.tls.disabledAlgorithms=SSLv3, RC4, \\\n    3DES_EDE_CBC, DES\n")
    assert [f for f in cli._pq_findings(PACK, str(tmp_path)) if f.category != "quantum-dependency"] == []


def test_named_groups_give_one_finding_each(tmp_path):
    got, unknown = _scan(tmp_path, "jdk.tls.namedGroups=X25519MLKEM768, x25519, secp256r1, ffdhe2048\n")
    assert got == {
        ("quantum-safe", "TLS: X25519MLKEM768 in jdk.tls.namedGroups", "1"),
        ("quantum-vulnerable", "TLS: x25519 in jdk.tls.namedGroups", "1"),
        ("quantum-vulnerable", "TLS: secp256r1 in jdk.tls.namedGroups", "1"),
        ("quantum-vulnerable", "TLS: ffdhe2048 in jdk.tls.namedGroups", "1"),
    } and unknown == []


def test_protocol_lists_are_comma_separated(tmp_path):
    got, _ = _scan(tmp_path, "jdk.tls.client.protocols=TLSv1.1,TLSv1.2,TLSv1.3\n"
                             "jdk.tls.server.protocols = TLSv1.3\n")
    assert got == {("quantum-weakened", "TLS: TLSv1.1 in jdk.tls.client.protocols", "1")}


def test_iana_cipher_suite_names_are_classified(tmp_path):
    got, unknown = _scan(tmp_path, "jdk.tls.server.cipherSuites=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,"
                                   "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384, TLS_RSA_WITH_AES_256_GCM_SHA384,"
                                   "TLS_AES_256_GCM_SHA384\n")
    assert got == {
        ("quantum-vulnerable", "TLS: TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 in jdk.tls.server.cipherSuites", "1"),
        ("quantum-vulnerable", "TLS: TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 in jdk.tls.server.cipherSuites", "1"),
        ("quantum-vulnerable", "TLS: TLS_RSA_WITH_AES_256_GCM_SHA384 in jdk.tls.server.cipherSuites", "1"),
    } and unknown == []


def test_a_custom_security_file_is_read(tmp_path):
    got, _ = _scan(tmp_path, "jdk.tls.namedGroups=secp384r1\n", name="custom.security")
    assert got == {("quantum-vulnerable", "TLS: secp384r1 in jdk.tls.namedGroups", "1")}


def test_a_comment_and_a_template_are_handled(tmp_path):
    (tmp_path / "java.security").write_text("# jdk.tls.namedGroups=secp256r1\n"
                                            "jdk.tls.namedGroups=${GROUPS}\n")
    result = configscan.scan_configs_detailed(PACK, [str(tmp_path)])
    assert result.findings == [] and result.templated == [f"{tmp_path / 'java.security'}:2"]


def test_a_disabled_tls13_makes_a_hybrid_group_not_negotiable(tmp_path):
    got, _ = _scan(tmp_path, "jdk.tls.disabledAlgorithms=SSLv3, TLSv1.3\n"
                             "jdk.tls.namedGroups=X25519MLKEM768\n")
    assert got == {("quantum-vulnerable", "TLS: X25519MLKEM768 in jdk.tls.namedGroups — cannot be negotiated: "
                                          "TLS 1.3 is not enabled (jdk.tls.disabledAlgorithms, line 1)", "2")}


def test_java_protocols_without_tls13_make_a_hybrid_group_not_negotiable(tmp_path):
    got, _ = _scan(tmp_path, "jdk.tls.server.protocols=TLSv1.2\njdk.tls.namedGroups=X25519MLKEM768\n")
    assert {c for c, _d, _l in got} == {"quantum-vulnerable"}
