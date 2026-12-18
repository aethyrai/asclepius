"""The settings reader reads Envoy `tls_params` and Caddy TLS settings.

Envoy keeps its TLS choices in YAML or JSON (`tls_params`: `ecdh_curves`, `cipher_suites`,
`signature_algorithms`, `tls_minimum_protocol_version`, `tls_maximum_protocol_version`). Caddy keeps
them in a `tls { }` block of a Caddyfile (`protocols`, `curves`, `ciphers`), or in the JSON
`tls_connection_policies`. Before this reader a scan gave no settings finding for either server.
"""
from asclepius import cli, configscan, packs

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))

ENVOY = """\
static_resources:
  listeners:
  - name: https
    filter_chains:
    - transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          common_tls_context:
            tls_params:
              tls_minimum_protocol_version: TLSv1_2
              tls_maximum_protocol_version: TLSv1_3
              ecdh_curves: [X25519MLKEM768, X25519, P-256]
              cipher_suites:
              - "[ECDHE-ECDSA-AES128-GCM-SHA256|ECDHE-ECDSA-CHACHA20-POLY1305]"
              - ECDHE-RSA-AES256-GCM-SHA384
              signature_algorithms:
              - ecdsa_secp256r1_sha256
"""

CADDYFILE = """\
{
\tservers {
\t\tprotocols h1 h2
\t}
}

example.com {
\ttls {
\t\tprotocols tls1.2 tls1.2
\t\tcurves x25519mlkem768 x25519   # the hybrid group first
\t\tciphers TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
\t}
\treverse_proxy localhost:8080
}
"""


def _detailed(tmp_path, text, name):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return configscan.scan_configs_detailed(PACK, [str(tmp_path)])


def _scan(tmp_path, text, name):
    result = _detailed(tmp_path, text, name)
    return {(f.category, f.detail, f.location.rsplit(":", 1)[1]) for f in result.findings}, result.names


# --- Envoy ------------------------------------------------------------------------------------------

def test_envoy_tls_params_give_one_finding_per_name_on_its_line(tmp_path):
    got, unknown = _scan(tmp_path, ENVOY, "envoy.yaml")
    assert got == {
        ("quantum-safe", "TLS: X25519MLKEM768 in ecdh_curves", "13"),
        ("quantum-vulnerable", "TLS: X25519 in ecdh_curves", "13"),
        ("quantum-vulnerable", "TLS: P-256 in ecdh_curves", "13"),
        ("quantum-vulnerable", "TLS: ECDHE-ECDSA-AES128-GCM-SHA256 in cipher_suites", "15"),
        ("quantum-vulnerable", "TLS: ECDHE-ECDSA-CHACHA20-POLY1305 in cipher_suites", "15"),
        ("quantum-vulnerable", "TLS: ECDHE-RSA-AES256-GCM-SHA384 in cipher_suites", "16"),
        ("quantum-vulnerable", "TLS: ecdsa_secp256r1_sha256 in signature_algorithms", "18"),
    } and unknown == []


def test_an_envoy_file_counts_as_read_and_other_yaml_does_not(tmp_path):
    (tmp_path / "values.yaml").write_text("replicas: 3\nimage: app\n")
    (tmp_path / "data.json").write_text('{"a": 1}\n')
    result = _detailed(tmp_path, ENVOY, "envoy.yaml")
    assert result.files_read == 1


def test_envoy_maximum_below_tls13_makes_the_hybrid_group_not_negotiable(tmp_path):
    text = ("tls_params:\n"
            "  tls_maximum_protocol_version: TLSv1_2\n"
            "  ecdh_curves:\n"
            "  - X25519MLKEM768\n")
    got, _ = _scan(tmp_path, text, "envoy.yaml")
    assert got == {("quantum-vulnerable",
                    "TLS: X25519MLKEM768 in ecdh_curves — cannot be negotiated: TLS 1.3 is not enabled "
                    "(tls_maximum_protocol_version, line 2)", "4")}


def test_envoy_minimum_protocol_is_classified_and_auto_is_not_a_finding(tmp_path):
    text = ("upstream:\n"
            "  tls_params:\n"
            "    tls_minimum_protocol_version: TLSv1_0\n"
            "    tls_maximum_protocol_version: TLS_AUTO\n")
    got, unknown = _scan(tmp_path, text, "envoy.yml")
    assert got == {("quantum-weakened", "TLS: TLSv1.0 in tls_minimum_protocol_version", "3")}
    assert unknown == []


def test_envoy_json_with_camel_case_names_is_read(tmp_path):
    text = ('{\n'
            '  "commonTlsContext": {\n'
            '    "tlsParams": {\n'
            '      "ecdhCurves": ["X25519", "X25519MLKEM768"],\n'
            '      "tlsMinimumProtocolVersion": "TLSv1_3"\n'
            '    }\n'
            '  }\n'
            '}\n')
    got, _ = _scan(tmp_path, text, "envoy.json")
    assert got == {("quantum-vulnerable", "TLS: X25519 in ecdhCurves", "4"),
                   ("quantum-safe", "TLS: X25519MLKEM768 in ecdhCurves", "4")}


def test_an_unknown_envoy_name_is_unclassified_never_dropped(tmp_path):
    got, unknown = _scan(tmp_path, "tls_params:\n  ecdh_curves: [FutureGroup9]\n", "envoy.yaml")
    assert got == set() and unknown == ["FutureGroup9"]


def test_a_template_value_in_envoy_is_disclosed(tmp_path):
    result = _detailed(tmp_path, 'tls_params:\n  ecdh_curves: "{{ .Values.curves }}"\n', "envoy.yaml")
    assert result.findings == [] and len(result.templated) == 1 and result.blocks_readiness


def test_an_envoy_file_that_does_not_parse_is_disclosed(tmp_path):
    # a Helm template is not YAML until it is rendered: the reader cannot speak for it
    helm = "tls_params:\n  {{- with .Values.tls }}\n  ecdh_curves: {{ .curves }}\n  {{- end }}\n"
    result = _detailed(tmp_path, helm, "templates/envoy.yaml")
    assert result.templated == [str(tmp_path / "templates" / "envoy.yaml") + ":1"]
    assert result.blocks_readiness
    # broken YAML with no template in it is a file the reader skipped
    result = _detailed(tmp_path / "b", "tls_params:\n  ecdh_curves: [X25519\n  - :\n", "envoy.yaml")
    assert result.skipped_files == 1 and result.blocks_readiness


def test_yaml_aliases_are_read_once_and_cannot_blow_up(tmp_path):
    text = ("x-tls: &tls\n"
            "  ecdh_curves: [X25519]\n"
            "a:\n"
            "  tls_params: *tls\n"
            "b:\n"
            "  tls_params: *tls\n")
    got, _ = _scan(tmp_path, text, "envoy.yaml")
    assert got == {("quantum-vulnerable", "TLS: X25519 in ecdh_curves", "2")}
    bomb = "tls_params: {}\n" + "a0: &a0 [x, x]\n" + "".join(
        f"a{i}: &a{i} [*a{i - 1}, *a{i - 1}]\n" for i in range(1, 60))
    result = _detailed(tmp_path / "bomb", bomb, "envoy.yaml")
    assert result.findings == [] and result.skipped_files == 0


def test_deeply_nested_yaml_is_a_skipped_file_not_a_crash(tmp_path):
    deep = "tls_params: 1\nx: " + "[" * 5000 + "]" * 5000 + "\n"
    result = _detailed(tmp_path, deep, "envoy.yaml")
    assert result.skipped_files == 1


def test_an_envoy_pq_allow_line_hides_the_finding_and_is_disclosed(tmp_path):
    text = "tls_params:\n  ecdh_curves: [X25519]  # pq-allow: legacy clients\n"
    result = _detailed(tmp_path, text, "envoy.yaml")
    assert result.findings == []
    assert result.suppressed == [str(tmp_path / "envoy.yaml") + ":2"]


def test_the_pattern_scan_does_not_count_an_envoy_name_twice(tmp_path):
    (tmp_path / "envoy.yaml").write_text(ENVOY)
    found = [f for f in cli._pq_findings(PACK, str(tmp_path)) if f.category != "quantum-dependency"]
    lines = [f.location.rsplit(":", 1)[1] for f in found if "X25519" in f.detail and "MLKEM" not in f.detail]
    assert lines == ["13"]


def test_other_keys_and_non_scalar_values_are_ignored(tmp_path):
    text = ("tls_params:\n"
            "  compliance_policies: [FIPS_202205]\n"
            "  ecdh_curves: {a: b}\n"
            "  cipher_suites: [[ECDHE-RSA-AES128-GCM-SHA256]]\n"
            "  tls_minimum_protocol_version: 3\n")
    got, unknown = _scan(tmp_path, text, "envoy.yaml")
    assert unknown == ["3"] and got == set()


# --- Caddy ------------------------------------------------------------------------------------------

def test_a_caddyfile_tls_block_is_read(tmp_path):
    got, unknown = _scan(tmp_path, CADDYFILE, "Caddyfile")
    not_negotiated = "cannot be negotiated: TLS 1.3 is not enabled (protocols, line 9)"
    assert got == {
        ("quantum-vulnerable", f"TLS: x25519mlkem768 in curves — {not_negotiated}", "10"),
        ("quantum-vulnerable", "TLS: x25519 in curves", "10"),
        ("quantum-vulnerable", "TLS: TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 in ciphers", "11"),
    } and unknown == []


def test_caddy_http_protocols_outside_a_tls_block_are_not_read(tmp_path):
    result = _detailed(tmp_path, "{\n\tservers {\n\t\tprotocols h1 h2 h3\n\t}\n}\n", "Caddyfile")
    assert result.findings == [] and result.names == [] and result.owned == set()


def test_caddyfile_names_templates_and_one_line_blocks(tmp_path):
    text = ("a.example { tls { curves x25519mlkem768 } }\n"
            "b.example {\n"
            "\ttls internal {\n"
            "\t\tprotocols tls1.3\n"
            "\t\tcurves {$CADDY_CURVES}\n"
            "\t}\n"
            "}\n")
    result = _detailed(tmp_path, text, "sites/prod.caddyfile")
    full = str(tmp_path / "sites" / "prod.caddyfile")
    assert {(f.category, f.detail, f.location) for f in result.findings} == {
        ("quantum-safe", "TLS: x25519mlkem768 in curves", f"{full}:1")}
    assert result.templated == [f"{full}:5"] and result.names == []
    assert _detailed(tmp_path / "t", "x {\n tls {\n  curves x25519\n }\n}\n",
                     "Caddyfile.j2").findings[0].detail == "TLS: x25519 in curves"


def test_a_caddyfile_line_over_the_limit_is_counted_not_read(tmp_path):
    from asclepius import engine
    text = "x {\n\ttls {\n\t\tcurves x25519 " + "p" * engine._MAX_LINE + "\n\t}\n}\n"
    result = _detailed(tmp_path, text, "Caddyfile")
    assert result.findings == [] and result.skipped_long_lines == 1 and result.blocks_readiness


def test_a_caddy_pq_allow_line_and_a_comment_line(tmp_path):
    text = ("x {\n"
            "\ttls {\n"
            "\t\t# curves x25519\n"
            "\t\tcurves x25519 # pq-allow: legacy clients\n"
            "\t\tprotocols\n"
            "\t}\n"
            "}\n"
            "}\n")
    result = _detailed(tmp_path, text, "Caddyfile")
    assert result.findings == [] and result.suppressed == [str(tmp_path / "Caddyfile") + ":4"]


def test_caddy_json_connection_policies_are_read(tmp_path):
    text = ('{"apps": {"http": {"servers": {"s": {"tls_connection_policies": [\n'
            '  {"protocol_min": "tls1.2", "protocol_max": "tls1.2",\n'
            '   "curves": ["x25519mlkem768", "secp256r1"],\n'
            '   "cipher_suites": ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"]},\n'
            '  "not-a-policy"\n'
            ']}}}}}\n')
    got, unknown = _scan(tmp_path, text, "caddy.json")
    not_negotiated = "cannot be negotiated: TLS 1.3 is not enabled (protocol_max, line 2)"
    assert got == {
        ("quantum-vulnerable", f"TLS: x25519mlkem768 in curves — {not_negotiated}", "3"),
        ("quantum-vulnerable", "TLS: secp256r1 in curves", "3"),
        ("quantum-vulnerable", "TLS: TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 in cipher_suites", "4"),
    } and unknown == []
