"""A settings directive after a block brace on the same line is read.

Before this rule the reader split a line on `;` only when the line started with an nginx `ssl_*`
directive. `server { ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384; }` started with `server`, so the reader
saw one unknown statement and gave no finding and no scope entry: a silent miss.

Block braces split a line into statements. A brace inside a template (`{{ x }}`, `{% x %}`, `${X}`,
`%{X}`, `<% x %>`) is part of the value, not a block.
"""
import pytest

from asclepius import configscan, packs

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
ECDHE = "TLS: ECDHE-RSA-AES256-GCM-SHA384 in ssl_ciphers"


def _scan(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    return configscan.scan_configs_detailed(PACK, [str(tmp_path)])


def _got(result):
    return {(f.category, f.detail, f.location.rsplit(":", 1)[1]) for f in result.findings}


def test_a_one_line_server_block_is_read(tmp_path):
    r = _scan(tmp_path, "nginx.conf",
              "server { ssl_protocols TLSv1.1 TLSv1.2; ssl_ecdh_curve prime256v1; "
              "ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384; }\n")
    assert _got(r) == {
        ("quantum-weakened", "TLS: TLSv1.1 in ssl_protocols", "1"),
        ("quantum-vulnerable", "TLS: prime256v1 in ssl_ecdh_curve", "1"),
        ("quantum-vulnerable", ECDHE, "1"),
    }
    assert r.names == []


def test_a_directive_after_another_directive_on_the_same_line_is_read(tmp_path):
    r = _scan(tmp_path, "nginx.conf", "server {\n  listen 443 ssl; ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\n}\n")
    assert _got(r) == {("quantum-vulnerable", ECDHE, "2")}


def test_nested_blocks_on_one_line(tmp_path):
    r = _scan(tmp_path, "nginx.conf",
              "http { server { location / { proxy_ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384; } } }\n")
    assert _got(r) == {("quantum-vulnerable", "TLS: ECDHE-RSA-AES256-GCM-SHA384 in proxy_ssl_ciphers", "1")}


def test_a_value_that_continues_on_the_next_line_after_a_brace(tmp_path):
    r = _scan(tmp_path, "nginx.conf",
              "server { ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:\n    DHE-RSA-AES256-GCM-SHA384; }\n")
    assert _got(r) == {("quantum-vulnerable", ECDHE, "1"),
                       ("quantum-vulnerable", "TLS: DHE-RSA-AES256-GCM-SHA384 in ssl_ciphers", "1")}
    assert {f"{tmp_path / 'nginx.conf'}:1", f"{tmp_path / 'nginx.conf'}:2"} <= r.owned


@pytest.mark.parametrize("value", ["{{ nginx_ciphers }}", "{% if x %}HIGH{% endif %}", "${SSL_CIPHERS}",
                                   "<%= @ciphers %>", "{{ nginx_ciphers"])
def test_a_template_brace_is_part_of_the_value(tmp_path, value):
    r = _scan(tmp_path, "nginx.conf", f"server {{ ssl_ciphers {value}; }}\n")
    assert r.findings == [] and r.names == []
    assert r.templated == [f"{tmp_path / 'nginx.conf'}:1"]


def test_an_apache_variable_brace_is_not_a_block(tmp_path):
    r = _scan(tmp_path, "ssl.conf", "SSLCipherSuite %{ENV:CIPHERS}\n")
    assert r.findings == [] and r.templated == [f"{tmp_path / 'ssl.conf'}:1"]


def test_a_commented_out_block_line_gives_no_finding(tmp_path):
    r = _scan(tmp_path, "nginx.conf", "# server { ssl_ciphers RC4-SHA; }\n")
    assert r.findings == [] and r.names == []


def test_a_dovecot_block_on_one_line(tmp_path):
    r = _scan(tmp_path, "dovecot.conf", "local 10.0.0.1 { ssl_cipher_list = ECDHE-RSA-AES256-GCM-SHA384 }\n")
    assert _got(r) == {("quantum-vulnerable", "TLS: ECDHE-RSA-AES256-GCM-SHA384 in ssl_cipher_list", "1")}


def test_a_regex_brace_in_a_location_is_harmless(tmp_path):
    r = _scan(tmp_path, "nginx.conf", "location ~ ^/a{2,}$ { ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384; }\n")
    assert _got(r) == {("quantum-vulnerable", ECDHE, "1")}


def test_an_ssh_file_is_not_split_on_braces(tmp_path):
    r = _scan(tmp_path, "sshd_config", "KexAlgorithms {{ kex }}\n")
    assert r.findings == [] and r.templated == [f"{tmp_path / 'sshd_config'}:1"]
