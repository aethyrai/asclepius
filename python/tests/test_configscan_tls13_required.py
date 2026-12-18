"""A post-quantum TLS group or signature needs TLS 1.3. Without it the server never negotiates it.

ML-KEM groups (X25519MLKEM768, SecP256r1MLKEM768, …) and ML-DSA signature schemes exist in TLS 1.3
only. Before this rule, `ssl_protocols TLSv1.2;` with `ssl_ecdh_curve X25519MLKEM768;` gave a
`quantum-safe` finding: progress that the server cannot deliver.

When a protocol directive in the same file excludes TLS 1.3, each post-quantum TLS name in the file
is `quantum-vulnerable`, and the detail names the protocol directive and its line. The rule is per
file and conservative: one directive that excludes TLS 1.3 is enough, because a file scan does not
know which server block a client reaches.
"""
import pytest

from asclepius import configscan, packs, report

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
NOT_NEGOTIATED = "cannot be negotiated: TLS 1.3 is not enabled"


def _scan(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    return configscan.scan_configs(PACK, [str(tmp_path)])[0]


def _hybrid(found, name="X25519MLKEM768"):
    [f] = [f for f in found if f.detail.startswith(f"TLS: {name} in ")]
    return f


@pytest.mark.parametrize("protocols", ["TLSv1.2", "TLSv1.1 TLSv1.2"])
def test_nginx_without_tls13_makes_the_hybrid_group_not_safe(tmp_path, protocols):
    found = _scan(tmp_path, "nginx.conf",
                  f"server {{\n  ssl_protocols {protocols};\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n}}\n")
    hybrid = _hybrid(found)
    assert hybrid.category == "quantum-vulnerable"
    assert NOT_NEGOTIATED in hybrid.detail and "ssl_protocols, line 2" in hybrid.detail
    assert hybrid.location.endswith(":3")
    # the classical fallback is still its own finding
    assert any(f.detail == "TLS: X25519 in ssl_ecdh_curve" and f.category == "quantum-vulnerable" for f in found)


def test_nginx_with_tls13_keeps_the_hybrid_group_safe(tmp_path):
    found = _scan(tmp_path, "nginx.conf",
                  "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n")
    assert _hybrid(found).category == "quantum-safe"
    assert NOT_NEGOTIATED not in _hybrid(found).detail


def test_no_protocol_directive_keeps_the_hybrid_group_safe(tmp_path):
    """An absent directive gives no finding: the defaults of the server are not known to a file scan."""
    found = _scan(tmp_path, "nginx.conf", "ssl_ecdh_curve X25519MLKEM768;\n")
    assert _hybrid(found).category == "quantum-safe"


def test_a_commented_out_protocol_line_does_not_count(tmp_path):
    found = _scan(tmp_path, "nginx.conf", "# ssl_protocols TLSv1.2;\nssl_ecdh_curve X25519MLKEM768;\n")
    assert _hybrid(found).category == "quantum-safe"


def test_the_rule_is_per_file(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (tmp_path / "a" / "nginx.conf").write_text("ssl_protocols TLSv1.2;\n")
    (tmp_path / "b" / "nginx.conf").write_text("ssl_ecdh_curve X25519MLKEM768;\n")
    found, _ = configscan.scan_configs(PACK, [str(tmp_path)])
    assert _hybrid(found).category == "quantum-safe"


@pytest.mark.parametrize("name, text", [
    ("ssl.conf", "SSLProtocol -all +TLSv1.2\nSSLOpenSSLConfCmd Groups X25519MLKEM768\n"),
    ("ssl.conf", "SSLProtocol all -TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768\n"),
    ("openssl.cnf", "MaxProtocol = TLSv1.2\nGroups = X25519MLKEM768\n"),
    ("nginx.conf", "ssl_conf_command MaxProtocol TLSv1.2;\nssl_ecdh_curve X25519MLKEM768;\n"),
    ("haproxy.cfg", "ssl-default-bind-options ssl-max-ver TLSv1.2\nssl-default-bind-curves X25519MLKEM768\n"),
    ("haproxy.cfg", "bind :443 ssl crt x.pem force-tlsv12 curves X25519MLKEM768\n"),
    ("haproxy.cfg", "bind :443 ssl crt x.pem no-tlsv13 curves X25519MLKEM768\n"),
    ("main.cf", "smtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1.3\ntls_eecdh_auto_curves = X25519MLKEM768\n"),
    ("main.cf", "smtpd_tls_protocols = <=TLSv1.2\ntls_eecdh_auto_curves = X25519MLKEM768\n"),
    ("main.cf", "smtpd_tls_protocols = TLSv1.2\ntls_eecdh_auto_curves = X25519MLKEM768\n"),
])
def test_each_server_family_that_excludes_tls13(tmp_path, name, text):
    found = _scan(tmp_path, name, text)
    hybrid = [f for f in found if "X25519MLKEM768" in f.detail]
    assert hybrid, f"{name}: the reader parsed no group directive"
    assert all(f.category == "quantum-vulnerable" and NOT_NEGOTIATED in f.detail for f in hybrid), hybrid


@pytest.mark.parametrize("name, text", [
    ("ssl.conf", "SSLProtocol all -SSLv3\nSSLOpenSSLConfCmd Groups X25519MLKEM768\n"),
    ("ssl.conf", "SSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768\n"),
    ("openssl.cnf", "MinProtocol = TLSv1.2\nGroups = X25519MLKEM768\n"),
    ("openssl.cnf", "MaxProtocol = TLSv1.3\nGroups = X25519MLKEM768\n"),
    ("haproxy.cfg", "ssl-default-bind-options ssl-min-ver TLSv1.2\nssl-default-bind-curves X25519MLKEM768\n"),
    ("main.cf", "smtpd_tls_protocols = >=TLSv1.2\ntls_eecdh_auto_curves = X25519MLKEM768\n"),
    ("main.cf", "smtpd_tls_protocols = !SSLv2, !SSLv3\ntls_eecdh_auto_curves = X25519MLKEM768\n"),
])
def test_each_server_family_that_allows_tls13(tmp_path, name, text):
    found = _scan(tmp_path, name, text)
    hybrid = [f for f in found if "X25519MLKEM768" in f.detail]
    assert hybrid, f"{name}: the reader parsed no group directive"
    assert all(f.category == "quantum-safe" for f in hybrid), hybrid


def test_a_post_quantum_signature_scheme_also_needs_tls13(tmp_path):
    found = _scan(tmp_path, "openssl.cnf", "MaxProtocol = TLSv1.2\nSignatureAlgorithms = mldsa65\n")
    [f] = [f for f in found if "mldsa65" in f.detail]
    assert f.category == "quantum-vulnerable" and "MaxProtocol, line 1" in f.detail


def test_the_cbom_name_of_a_not_negotiated_group_is_still_the_group(tmp_path):
    found = _scan(tmp_path, "nginx.conf", "ssl_protocols TLSv1.2;\nssl_ecdh_curve X25519MLKEM768;\n")
    assert report._algo_name(_hybrid(found).detail) == "X25519MLKEM768 (TLS setting)"


def test_a_templated_protocol_value_does_not_change_the_group(tmp_path):
    """A template fills in the value: the scope already lists it and blocks readiness."""
    found = _scan(tmp_path, "nginx.conf", "ssl_protocols {{ protocols }};\nssl_ecdh_curve X25519MLKEM768;\n")
    assert _hybrid(found).category == "quantum-safe"
