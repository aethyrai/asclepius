"""Reader for SSH and TLS settings files: one finding per algorithm NAME in a known directive.

A regex over a settings file cannot tell `KexAlgorithms -diffie-hellman-group1-sha1` (a removal)
from a use, or a commented-out cipher from a live one. This reader parses the directives that
choose algorithms and classifies each NAME against the pack's `config_algorithms` table.

Which names are vulnerable is data (the pack). How a file is parsed is code (here).

Servers read: OpenSSH, nginx (and its proxy/grpc/uwsgi/mail/stream variants), Apache mod_ssl,
HAProxy, OpenSSL config, Dovecot, Postfix, Java security properties, Envoy (`tls_params` in YAML or
JSON), Caddy (a `tls { }` block of a Caddyfile, or `tls_connection_policies` in its JSON).
Templates and backups of those files are read too
(`sshd_config.j2`, `nginx.conf.template`, `ssl.conf.bak`): a source repository holds templates.

Limits, disclosed in the scan scope:
- A directive that is ABSENT gives no finding: a file scan does not know the defaults of the server.
- `Include` is not followed (an included file is read when the walk reaches it).
- A template expression (`{{ ciphers }}`) is a name the pack does not know: it is unclassified.
- A name that no list matches is UNCLASSIFIED: reported with its file and line, never dropped and
  never guessed. An unclassified name blocks a readiness claim, like an unreadable path.
- Nothing is dropped silently: a skipped long line, a settings file that cannot be read and a hit
  cap are all counted, and each one blocks a readiness claim.

Read-only, bounded: the same directory pruning, depth limit, size cap and long-line limit as
`engine.scan_crypto`.
"""
from __future__ import annotations

import dataclasses
import fnmatch
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import engine
from .engine import Finding
from .packs import Pack

# precedence: a hybrid name is safe; a full suite name wins over a selector keyword
_STATUS_ORDER = ("safe", "vulnerable", "weakened", "selector", "neutral")
_SELECTOR_NOTE = "selector: expands to classical key exchange"
# A directive value that a template engine fills in (Jinja, ERB, shell/envsubst, nginx variable).
_TEMPLATE = re.compile(r"\{\{|\{%|<%|\$\{|%\{|\$[A-Za-z_]")
# A template expression or a variable whose braces are part of the value, not a block. An expression
# that does not close on the line runs to the end of the line.
_TEMPLATE_SPAN = re.compile(r"\{\{.*?(?:\}\}|$)|\{%.*?(?:%\}|$)|<%.*?(?:%>|$)|[$%]\{[^}]*(?:\}|$)")
# A file with one of these extensions is code, data or a document — never an sshd settings file,
# whatever its name (`ssh_config.py`, `ssh-config-notes.md`).
_NOT_SETTINGS_EXTS = engine._SOURCE_EXTS | engine._DOC_EXTS | frozenset(
    (".json", ".yaml", ".yml", ".toml", ".xml", ".lock", ".csv", ".log"))
_CATEGORY = {"safe": "quantum-safe", "vulnerable": "quantum-vulnerable", "weakened": "quantum-weakened"}
_MAX_FINDINGS = 10_000      # DoS guard on a hostile tree — hitting it is disclosed (`truncated`)
_MAX_UNKNOWN = 1_000
_MAX_NAME = 128             # a name is printed in reports: bound it
_MAX_JOIN = 50              # physical lines one directive may span

# Template and backup suffixes, stripped (repeatedly) before a file name is matched.
_WRAPPER_SUFFIXES = (".j2", ".jinja", ".jinja2", ".erb", ".tmpl", ".tpl", ".template", ".bak", ".orig",
                     ".old", ".dist", ".sample", ".example", ".default", ".save", ".in")
_SSH_DIRS = frozenset(("sshd_config.d", "ssh_config.d"))
_SSH_GLOB = "*ssh*config*"
_TLS_EXTS = (".conf", ".cnf", ".cfg", ".cf")
_TLS_DIRS = frozenset(("sites-available", "sites-enabled", "conf.d"))

_SSH_DIRECTIVES = {d.lower(): d for d in (
    "KexAlgorithms", "HostKeyAlgorithms", "PubkeyAcceptedAlgorithms", "PubkeyAcceptedKeyTypes",
    "Ciphers", "MACs", "CASignatureAlgorithms", "HostbasedAcceptedAlgorithms",
    "HostbasedAcceptedKeyTypes", "GSSAPIKexAlgorithms")}
# `HostKey /etc/ssh/ssh_host_rsa_key`: the conventional file name states the key type.
_HOSTKEY_FILE = re.compile(r"ssh_host_(rsa|ecdsa|ed25519|dsa)_key")
_HOSTKEY_NAME = {"rsa": "ssh-rsa", "dsa": "ssh-dss", "ed25519": "ssh-ed25519", "ecdsa": "ecdsa-sha2-nistp256"}

# Value kinds: "ciphers" | "groups" | "protocols" | "minproto" | "apache-protocols" |
#              "postfix-protocols" | "dh" | "sigalgs"
# nginx: ssl_ciphers, proxy_ssl_ciphers, grpc_ssl_protocols, uwsgi_ssl_ciphers, … (any prefix)
_NGINX = re.compile(r"^((?:[a-z0-9]+_)*ssl_)(ciphers|protocols|ecdh_curve|dhparam|conf_command)$")
_NGINX_KIND = {"ciphers": "ciphers", "protocols": "protocols", "ecdh_curve": "groups", "dhparam": "dh"}
_APACHE = {"sslprotocol": ("SSLProtocol", "apache-protocols"),
           "sslproxyprotocol": ("SSLProxyProtocol", "apache-protocols"),
           "sslciphersuite": ("SSLCipherSuite", "ciphers"),
           "sslproxyciphersuite": ("SSLProxyCipherSuite", "ciphers")}
_HAPROXY_LINE = {f"ssl-default-{side}-{what}": kind
                 for side in ("bind", "server")
                 for what, kind in (("ciphers", "ciphers"), ("ciphersuites", "ciphers"), ("curves", "groups"),
                                    ("sigalgs", "sigalgs"), ("client-sigalgs", "sigalgs"))}
_HAPROXY_OPTION_LINES = frozenset(("bind", "server", "default-server",
                                   "ssl-default-bind-options", "ssl-default-server-options"))
_HAPROXY_KEYWORDS = {"ssl-min-ver": "minproto", "ssl-max-ver": "minproto", "curves": "groups",
                     "ciphers": "ciphers", "ciphersuites": "ciphers", "sigalgs": "sigalgs",
                     "client-sigalgs": "sigalgs"}
_HAPROXY_FLAGS = {"force-sslv3": "SSLv3", "force-tlsv10": "TLSv1.0", "force-tlsv11": "TLSv1.1"}
# OpenSSL configuration commands: openssl.cnf keys, Apache SSLOpenSSLConfCmd, nginx ssl_conf_command.
_OPENSSL = {"cipherstring": ("CipherString", "ciphers"), "ciphersuites": ("Ciphersuites", "ciphers"),
            "minprotocol": ("MinProtocol", "minproto"), "maxprotocol": ("MaxProtocol", "minproto"),
            "groups": ("Groups", "groups"), "curves": ("Curves", "groups"),
            "ecdhparameters": ("ECDHParameters", "groups"), "dhparameters": ("DHParameters", "dh"),
            "signaturealgorithms": ("SignatureAlgorithms", "sigalgs"),
            "clientsignaturealgorithms": ("ClientSignatureAlgorithms", "sigalgs"),
            "protocol": ("Protocol", "apache-protocols")}
# `key = value` files with names specific enough to read in any settings file (Dovecot, Postfix).
_DOVECOT = {"ssl_cipher_list": "ciphers", "ssl_cipher_suites": "ciphers", "ssl_min_protocol": "minproto",
            "ssl_curve_list": "groups", "ssl_dh": "dh"}
# Java security properties (`java.security`, a `*.security` override file). A disabled or legacy list
# REMOVES names: the line is read (so a source pattern does not flag it) and gives no finding.
_JAVA = {"jdk.tls.disabledalgorithms": "disabled", "jdk.certpath.disabledalgorithms": "disabled",
         "jdk.jar.disabledalgorithms": "disabled", "jdk.tls.legacyalgorithms": "disabled",
         "jdk.security.legacyalgorithms": "disabled", "jdk.tls.namedgroups": "groups",
         "jdk.tls.client.protocols": "protocols", "jdk.tls.server.protocols": "protocols",
         "jdk.tls.client.ciphersuites": "ciphers", "jdk.tls.server.ciphersuites": "ciphers"}
# Envoy `tls_params` (YAML or JSON; the JSON form of a proto may use camelCase names) and Caddy JSON
# `tls_connection_policies`: key -> value kind. "min" and "max" are protocol versions.
_YAML_EXTS = frozenset((".yaml", ".yml", ".json"))
_YAML_MARKERS = ("tls_params", "tlsParams", "tls_connection_policies")
_ENVOY = {"ecdh_curves": "groups", "ecdhCurves": "groups", "cipher_suites": "ciphers",
          "cipherSuites": "ciphers", "signature_algorithms": "sigalgs", "signatureAlgorithms": "sigalgs",
          "tls_minimum_protocol_version": "min", "tlsMinimumProtocolVersion": "min",
          "tls_maximum_protocol_version": "max", "tlsMaximumProtocolVersion": "max"}
_CADDY_JSON = {"curves": "groups", "cipher_suites": "ciphers", "protocol_min": "min", "protocol_max": "max"}
# Caddyfile subdirectives, read inside a `tls { }` block only (`protocols h1 h2` elsewhere is HTTP)
_CADDY = {"protocols": "protocol-range", "curves": "groups", "ciphers": "ciphers"}
_CADDY_PLACEHOLDER = re.compile(r"\{[$\w.:-]+\}")      # {$ENV_VAR}, {env.X}
_CADDY_COMMENT = re.compile(r"(?:^|\s)#.*$")
_PROTOCOL_NAMES = {"tlsv1_0": "TLSv1.0", "tlsv1_1": "TLSv1.1", "tlsv1_2": "TLSv1.2", "tlsv1_3": "TLSv1.3",
                   "tls1.0": "TLSv1.0", "tls1.1": "TLSv1.1", "tls1.2": "TLSv1.2", "tls1.3": "TLSv1.3"}
_KV_LINE = re.compile(r"^([A-Za-z_][\w.-]*)\s*=\s*(.*)$")
_SPLIT_LIST = re.compile(r"[:,\s/]+")
_DH_LABEL = "finite-field DH parameters"
# A post-quantum TLS group (ML-KEM) or signature scheme (ML-DSA) exists in TLS 1.3 only.
_BELOW_TLS13 = frozenset(("sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1", "tlsv1.2"))
_HAPROXY_NO_TLS13 = frozenset(("force-sslv3", "force-tlsv10", "force-tlsv11", "force-tlsv12", "no-tlsv13"))
_NOT_NEGOTIATED = "cannot be negotiated: TLS 1.3 is not enabled"


@dataclass
class ConfigScan:
    """What the settings reader found, and everything it could NOT speak for."""
    findings: list[Finding] = field(default_factory=list)
    unknown: dict[str, str] = field(default_factory=dict)   # unclassified name -> first `path:line`
    owned: set[str] = field(default_factory=set)             # `path:line` of every directive line parsed
    ran: bool = False                 # False: the pack has no `config_algorithms` table — nothing read
    files_read: int = 0
    skipped_long_lines: int = 0       # lines over the engine limit: NOT parsed
    skipped_files: int = 0            # settings files the capped reader refused: NOT parsed
    truncated: bool = False           # a cap was hit: findings or names are missing
    templated: list[str] = field(default_factory=list)   # `path:line` of a directive a template fills in
    # `path:line` of each line where a `pq-allow` marker hides a finding. The reader fills in its own
    # directive lines; the caller adds the lines of the pattern scan. Disclosed in each output, and a
    # signed statement is not "ready" while one exists.
    suppressed: list[str] = field(default_factory=list)

    @property
    def names(self) -> list[str]:
        return sorted(self.unknown)

    @property
    def blocks_readiness(self) -> bool:
        """True when this scan cannot support a "no vulnerable settings" claim (fail closed)."""
        return (bool(self.unknown) or bool(self.templated) or self.truncated
                or self.skipped_long_lines > 0 or self.skipped_files > 0)

    @property
    def suppressed_scope(self) -> dict:
        return {"count": len(self.suppressed), "sample": self.suppressed[:20]}


def _classify(table: dict[str, tuple[str, ...]], name: str) -> str | None:
    """Status of `name` in one family of the pack table, or None when no list matches it."""
    low = name.lower()
    for status in _STATUS_ORDER:
        if any(fnmatch.fnmatchcase(low, pat.lower()) for pat in table.get(status, ())):
            return status
    return None


def _strip_value(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return value.strip()


def _cipher_tokens(value: str) -> list[list[str]]:
    """The names a cipher string ENABLES, one list per token: `a+b` is one token with two parts.
    `!x` and `-x` remove, `@x` is a control."""
    out: list[list[str]] = []
    for token in _SPLIT_LIST.split(value):
        token = token.strip("\"'")
        if not token or token[0] in "!-@":
            continue
        token = token.split("@", 1)[0]      # DEFAULT@SECLEVEL=2
        parts = [part for part in token.lstrip("+").split("+") if part]
        if parts:
            out.append(parts)
    return out


def _group_names(value: str) -> list[str]:
    # OpenSSL 3.5 group lists mark a name with `?` (optional) or `*` (send a key share)
    names = (t.strip("\"'") for t in _SPLIT_LIST.split(value))
    return [t.lstrip("?*") for t in names if t.lstrip("?*-") and not t.startswith("-")]


class _Collector:
    def __init__(self, pack: Pack, target: str, result: ConfigScan) -> None:
        self.tables = pack.config_algorithms
        self.target = target
        self.r = result
        self._seen: set[tuple[str, str]] = set()
        # (directive, line) of each protocol directive of the current file that excludes TLS 1.3
        self.no_tls13: list[tuple[str, str]] = []

    def exclude_tls13(self, directive: str, loc: str) -> None:
        self.no_tls13.append((directive, loc.rsplit(":", 1)[1]))

    def require_tls13(self, start: int) -> None:
        """A post-quantum TLS name of this file (findings from `start` on) is not negotiated when a
        protocol directive of the file excludes TLS 1.3. Per file and conservative: a file scan does
        not know which server block a client reaches."""
        if not self.no_tls13:
            return
        directive, line = self.no_tls13[0]
        for i in range(start, len(self.r.findings)):
            f = self.r.findings[i]
            if f.category == "quantum-safe" and f.detail.startswith("TLS: "):
                self.r.findings[i] = dataclasses.replace(
                    f, category="quantum-vulnerable",
                    detail=f"{f.detail} — {_NOT_NEGOTIATED} ({directive}, line {line})")

    def _check_tls13(self, kind: str, directive: str, value: str, loc: str) -> None:
        """Record `directive` when its value leaves TLS 1.3 out."""
        tokens = [t for t in re.split(r"[,\s]+", value.lower()) if t]
        if kind == "protocols":
            enabled = [t.lstrip("+") for t in tokens if not t.startswith("!")]
            excludes = bool(enabled) and "tlsv1.3" not in enabled
        elif kind == "apache-protocols":
            # `all -SSLv3` and `+TLSv1.2` start from the default set; `-all +TLSv1.2` and `TLSv1.2` do not
            from_default = bool(tokens) and (tokens[0] in ("all", "+all")
                                             or (tokens[0][0] in "+-" and tokens[0] != "-all"))
            added = {t.lstrip("+") for t in tokens if not t.startswith("-")}
            excludes = "-tlsv1.3" in tokens or not (from_default or added & {"all", "tlsv1.3"})
        elif kind == "minproto":
            is_max = "maxprotocol" in directive.lower().replace(" ", "") or "max-ver" in directive.lower()
            excludes = is_max and bool(tokens) and tokens[0] in _BELOW_TLS13
        else:  # "postfix-protocols": `!TLSv1.3`, `<=TLSv1.2`, or a list of protocols without TLSv1.3
            plain = [t for t in tokens if t[0] not in "!<>"]
            excludes = ("!tlsv1.3" in tokens or any(t.startswith("<=") and t[2:] in _BELOW_TLS13 for t in tokens)
                        or (bool(plain) and "tlsv1.3" not in plain))
        if excludes:
            self.exclude_tls13(directive, loc)

    def add(self, family: str, proto: str, name: str, directive: str, loc: str,
            *, detail_name: str | None = None, confidence: str = "high") -> None:
        name = name[:_MAX_NAME]
        status = _classify(self.tables.get(family, {}), name)
        if status is None:
            if name not in self.r.unknown:
                if len(self.r.unknown) >= _MAX_UNKNOWN:
                    self.r.truncated = True
                else:
                    self.r.unknown[name] = loc
            return
        if status == "selector":
            # A keyword such as HIGH names no suite: it expands to suites with classical key exchange.
            # The USE is certain (only the exact suite list is not known), so the finding is high
            # confidence and fails a gate. The detail text says that the list is inexact.
            status = "vulnerable"
            detail_name = f"{name} ({_SELECTOR_NOTE})"
        category = _CATEGORY.get(status)
        if category is None:
            return                           # neutral: known, and not a finding
        detail = f"{proto}: {detail_name or name} in {directive}"
        if (detail, loc) in self._seen:
            return                           # a name repeated in one directive is one finding
        if len(self.r.findings) >= _MAX_FINDINGS:
            self.r.truncated = True
            return
        self._seen.add((detail, loc))
        self.r.findings.append(Finding(target=self.target, category=category, detail=detail,
                                       location=loc, confidence=confidence))

    def template(self, value: str, loc: str) -> bool:
        """True (and one scope entry) when a template fills in `value`: the names are not in the file."""
        if not _TEMPLATE.search(value):
            return False
        self.r.owned.add(loc)
        if loc not in self.r.templated:
            self.r.templated.append(loc)
        return True

    def value(self, kind: str, directive: str, value: str, loc: str) -> None:
        self.r.owned.add(loc)
        if self.template(value, loc):
            return
        value = _strip_value(value)
        if kind == "disabled":
            # a removal list: read, and not a use. A list that turns TLS 1.3 off excludes it.
            if directive.lower() == "jdk.tls.disabledalgorithms" and re.search(r"(?i)\btlsv1\.3\b", value):
                self.exclude_tls13(directive, loc)
            return
        if kind in ("protocols", "apache-protocols", "minproto", "postfix-protocols"):
            self._check_tls13(kind, directive, value, loc)
        if kind == "sigalgs":
            # `RSA+SHA256:ecdsa_secp256r1_sha256`: the part before `+` is the signature algorithm;
            # the hash after it is not a cipher-string selector
            for token in _SPLIT_LIST.split(value):
                token = token.strip("\"'")
                if token and token[0] not in "!-@":
                    self.add("tls", "TLS", token.split("+", 1)[0] or token, directive, loc)
        elif kind == "ciphers":
            for names in _cipher_tokens(value):
                # `ECDHE+AESGCM`: when a part names an algorithm, a selector part beside it only
                # narrows the set — report the algorithm, not the keyword
                table = self.tables.get("tls", {})
                named = [n for n in names if _classify(table, n) not in ("selector", "neutral")]
                for name in named or names:
                    self.add("tls", "TLS", name, directive, loc)
        elif kind == "groups":
            for name in _group_names(value):
                self.add("tls", "TLS", name, directive, loc)
        elif kind == "protocols":
            for name in value.replace(",", " ").split():
                if not name.startswith("!"):
                    self.add("tls_protocols", "TLS", name.lstrip("+"), directive, loc)
        elif kind == "minproto":
            if value.split():
                self.add("tls_protocols", "TLS", value.split()[0], directive, loc)
        elif kind == "dh":
            self.add("tls", "TLS", "DH", directive, loc, detail_name=_DH_LABEL)
        elif kind == "postfix-protocols":
            self._postfix_protocols(directive, value, loc)
        else:  # "apache-protocols": `all -SSLv3`, `-all +TLSv1.2`, `TLSv1.2`, `-ALL,TLSv1`
            self._apache_protocols(directive, value, loc)

    def _apache_protocols(self, directive: str, value: str, loc: str) -> None:
        tokens = [t for t in re.split(r"[,\s]+", value) if t]
        removed = {t[1:].lower() for t in tokens if t.startswith("-")}
        for t in tokens:
            if t.startswith("-"):
                continue
            name = t.lstrip("+")
            if name.lower() == "all":
                if not {"tlsv1", "tlsv1.1"} <= removed:
                    # which old versions `all` still means depends on the server build: low confidence
                    self.add("tls_protocols", "TLS", "TLSv1", directive, loc, confidence="low",
                             detail_name="all (includes TLSv1 and TLSv1.1)")
            elif name:
                self.add("tls_protocols", "TLS", name, directive, loc)

    def _postfix_protocols(self, directive: str, value: str, loc: str) -> None:
        # `!SSLv2, !SSLv3, TLSv1, >=TLSv1.1`: `!x` removes, `>=x` is a floor, `<=x` is a ceiling
        for token in (t for t in re.split(r"[,\s]+", value) if t):
            if token.startswith(("!", "<=")):
                continue
            self.add("tls_protocols", "TLS", token[2:] if token.startswith(">=") else token, directive, loc)


def _probe(col: _Collector) -> _Collector:
    """A collector with the same table and an empty result: it reads a line without reporting it."""
    return _Collector(Pack(id="probe", name="probe", config_algorithms=col.tables), col.target, ConfigScan())


def _guarded(col: _Collector, raw: str, loc: str, work) -> None:
    """Run `work(collector)` for a directive on the physical line `raw`. On a `pq-allow` line report
    nothing, and record the line when it HIDES a finding."""
    if not engine._line_is_suppressed(raw):
        work(col)
        return
    probe = _probe(col)
    work(probe)
    if any(f.category != "quantum-safe" for f in probe.r.findings) and loc not in col.r.suppressed:
        col.r.suppressed.append(loc)
    col.r.owned |= probe.r.owned


def _setting(col: _Collector, kind: str, directive: str, value: str, loc: str) -> None:
    """One value of an Envoy or Caddy setting. `kind` is a `_Collector.value` kind, or "min" / "max"
    for a protocol version (`TLSv1_2`, `tls1.2`; `TLS_AUTO` is the server default)."""
    if kind not in ("min", "max"):
        if kind == "ciphers":       # Envoy `[A|B]`: an equal-preference group of two suites
            value = value.replace("[", " ").replace("]", " ").replace("|", ":")
        col.value(kind, directive, value, loc)
        return
    col.r.owned.add(loc)
    if col.template(value, loc) or value.strip().lower() == "tls_auto":
        return
    name = _PROTOCOL_NAMES.get(value.strip().lower(), value.strip())
    if kind == "max" and name.lower() in _BELOW_TLS13:
        col.exclude_tls13(directive, loc)
    col.add("tls_protocols", "TLS", name, directive, loc)


def _yaml_settings(col: _Collector, mapping: yaml.MappingNode, keys: dict[str, str], lines: list[str],
                   full: str) -> None:
    for key, val in mapping.value:
        kind = keys.get(key.value) if isinstance(key, yaml.ScalarNode) else None
        if kind is None:
            continue
        items = [val] if isinstance(val, yaml.ScalarNode) else (
            val.value if isinstance(val, yaml.SequenceNode) else [])
        for item in items:
            if not isinstance(item, yaml.ScalarNode):
                continue                     # a nested list or a mapping: not a value Envoy or Caddy takes
            lineno = item.start_mark.line + 1
            loc = f"{full}:{lineno}"
            _guarded(col, lines[lineno - 1], loc,
                     lambda c, k=kind, d=key.value, v=item.value, lc=loc: _setting(c, k, d, v, lc))


def _scan_yaml(col: _Collector, text: str, full: str) -> None:
    """Envoy `tls_params` and Caddy `tls_connection_policies` anywhere in a YAML or JSON file.

    The file is composed, not loaded: each node keeps its line, and an alias is the same node, so a
    node is read once (an alias bomb costs no more than its text). A file that does not parse is not
    read: a template (a Helm chart) is disclosed as templated, anything else as a skipped file."""
    try:
        docs = [d for d in yaml.compose_all(text, Loader=yaml.SafeLoader) if d is not None]
    except (yaml.YAMLError, RecursionError):
        if _TEMPLATE.search(text):
            col.r.templated.append(f"{full}:1")
        else:
            col.r.skipped_files += 1
        return
    lines = text.splitlines()
    start, col.no_tls13 = len(col.r.findings), []
    seen: set[int] = set()       # nodes walked
    read: set[int] = set()       # settings mappings read (an anchored one is walked before its alias)
    stack: list[yaml.Node] = list(reversed(docs))
    while stack:
        node = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, yaml.SequenceNode):
            stack.extend(reversed(node.value))
        elif isinstance(node, yaml.MappingNode):
            for key, val in reversed(node.value):
                name = key.value if isinstance(key, yaml.ScalarNode) else None
                if name in ("tls_params", "tlsParams") and isinstance(val, yaml.MappingNode):
                    if id(val) not in read:
                        read.add(id(val))
                        _yaml_settings(col, val, _ENVOY, lines, full)
                elif name == "tls_connection_policies" and isinstance(val, yaml.SequenceNode):
                    for policy in val.value:
                        if isinstance(policy, yaml.MappingNode) and id(policy) not in read:
                            read.add(id(policy))
                            _yaml_settings(col, policy, _CADDY_JSON, lines, full)
                else:
                    stack.append(val)
    col.require_tls13(start)


def _caddy_statement(col: _Collector, tokens: list[str], loc: str) -> None:
    kind = _CADDY.get(tokens[0].lower())
    if kind is None or len(tokens) < 2:
        return
    directive, args = tokens[0], tokens[1:]
    if _CADDY_PLACEHOLDER.search(" ".join(args)):
        col.r.owned.add(loc)                 # an environment placeholder fills in the names
        if loc not in col.r.templated:
            col.r.templated.append(loc)
        return
    if kind == "protocol-range":             # `protocols <min> [<max>]`
        _setting(col, "min", directive, args[0], loc)
        if len(args) > 1:
            _setting(col, "max", directive, args[1], loc)
    else:
        col.value(kind, directive, " ".join(args), loc)


def _scan_caddy(col: _Collector, text: str, full: str) -> None:
    """The `tls { }` blocks of a Caddyfile. A block opens with `{` at the end of a token list and
    closes with `}`; a statement ends at the end of its line or at a brace."""
    start, col.no_tls13 = len(col.r.findings), []
    blocks: list[str] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        if len(raw) > engine._MAX_LINE:
            col.r.skipped_long_lines += 1
            continue
        loc = f"{full}:{lineno}"
        stmt: list[str] = []
        for tok in [*_CADDY_COMMENT.sub("", raw).split(), "\n"]:
            if tok not in ("{", "}", "\n"):
                stmt.append(tok)
                continue
            if tok == "{":
                blocks.append(stmt[0].lower() if stmt else "")
            else:
                if stmt and blocks and blocks[-1] == "tls":
                    _guarded(col, raw, loc, lambda c, t=stmt, lc=loc: _caddy_statement(c, t, lc))
                if tok == "}" and blocks:
                    blocks.pop()
            stmt = []
    col.require_tls13(start)


def _ssh_statement(col: _Collector, line: str, loc: str, _openssl_file: bool) -> None:
    parts = re.split(r"[\s=]+", line.strip(), maxsplit=1)
    key = parts[0].lower()
    value = _strip_value(parts[1]) if len(parts) > 1 else ""
    if key == "hostkey":
        m = _HOSTKEY_FILE.search(os.path.basename(value))
        if m:                                # an unconventional file name states nothing: no finding
            col.r.owned.add(loc)
            name = _HOSTKEY_NAME[m.group(1)]
            col.add("ssh", "SSH", name, "HostKey", loc,
                    detail_name="ecdsa-sha2 (curve from the key file)" if m.group(1) == "ecdsa" else None)
        return
    directive = _SSH_DIRECTIVES.get(key)
    if directive is None:
        return
    col.r.owned.add(loc)
    if col.template(value, loc):
        return
    if value.startswith("-"):
        return                               # removes names from the default set: nothing is enabled
    for name in value.lstrip("+^").split(","):
        name = name.strip()
        if name:
            col.add("ssh", "SSH", name, directive, loc)


def _openssl_command(col: _Collector, prefix: str, rest: str, loc: str) -> None:
    """`<Command> <value>` after Apache `SSLOpenSSLConfCmd` or nginx `ssl_conf_command`."""
    cmd = rest.split(None, 1)
    entry = _OPENSSL.get(cmd[0].lower()) if cmd else None
    if entry and len(cmd) > 1:
        col.value(entry[1], f"{prefix} {entry[0]}", cmd[1], loc)


def _tls_statement(col: _Collector, line: str, loc: str, openssl_file: bool) -> None:
    stripped = line.strip()              # never empty: the caller skips blank statements
    parts = stripped.split(None, 1)
    key, rest = parts[0].lower(), (parts[1] if len(parts) > 1 else "")
    m = _NGINX.match(key)
    if m:
        rest = rest.lstrip("= ")         # Dovecot 2.2 writes `ssl_protocols = !SSLv3`
        if m.group(2) == "conf_command":
            _openssl_command(col, key, rest, loc)
        else:
            col.value(_NGINX_KIND[m.group(2)], key, rest, loc)
        return
    if key in _APACHE:
        display, kind = _APACHE[key]
        value = _strip_value(rest)
        first = value.split(None, 1)
        if kind == "ciphers" and first[0:1] in (["TLSv1.3"], ["SSL"]):   # optional protocol selector
            value = first[1] if len(first) > 1 else ""
        col.value(kind, display, value, loc)
        return
    if key == "sslopensslconfcmd":
        _openssl_command(col, "SSLOpenSSLConfCmd", rest, loc)
        return
    if key in _HAPROXY_LINE:
        col.value(_HAPROXY_LINE[key], key, rest, loc)
        return
    if key in _HAPROXY_OPTION_LINES:
        tokens = rest.split()
        for i, tok in enumerate(tokens):
            if tok in _HAPROXY_NO_TLS13:
                col.r.owned.add(loc)
                col.exclude_tls13(tok, loc)
            if tok in _HAPROXY_FLAGS:
                col.add("tls_protocols", "TLS", _HAPROXY_FLAGS[tok], tok, loc)
            elif tok in _HAPROXY_KEYWORDS and i + 1 < len(tokens):
                col.value(_HAPROXY_KEYWORDS[tok], tok, tokens[i + 1], loc)
        return
    kv = _KV_LINE.match(stripped)
    if not kv:
        return
    name, value = kv.group(1), kv.group(2)
    low = name.lower()
    if low in _DOVECOT:
        col.value(_DOVECOT[low], low, value, loc)
    elif low in _JAVA:
        col.value(_JAVA[low], name, value, loc)
    elif "tls" in low and low.endswith("cipherlist"):          # Postfix tls_high_cipherlist, …
        col.value("ciphers", low, value, loc)
    elif "tls" in low and low.endswith("_protocols"):          # Postfix smtpd_tls_mandatory_protocols, …
        col.value("postfix-protocols", low, value, loc)
    elif "tls" in low and low.endswith("_curves"):             # Postfix tls_eecdh_auto_curves, …
        col.value("groups", low, value, loc)
    elif openssl_file and low in _OPENSSL:
        # generic names (`Groups`, `Curves`, `Protocol`) mean something else in an unrelated .cfg:
        # read them in an OpenSSL configuration file only
        col.value(_OPENSSL[low][1], _OPENSSL[low][0], value, loc)


def _base_name(fn: str) -> str:
    """Lower-case file name without template/backup suffixes: `nginx.conf.j2.bak` -> `nginx.conf`."""
    low = fn.lower()
    stripped = True
    while stripped:
        stripped = False
        for suffix in _WRAPPER_SUFFIXES:
            if low.endswith(suffix) and len(low) > len(suffix):
                low, stripped = low[:-len(suffix)], True
    return low


def _file_kind(dirpath: str, fn: str) -> tuple[str, bool] | None:
    """("ssh" | "tls" | "yaml" | "caddy", is an OpenSSL configuration file) for a settings file, else
    None. A "yaml" file (YAML or JSON) is read only when it names an Envoy or Caddy TLS key."""
    low = _base_name(fn)
    parent = os.path.basename(dirpath).lower()
    if os.path.splitext(low)[1] in _YAML_EXTS and parent not in _SSH_DIRS:
        return "yaml", False
    if low == "caddyfile" or low.startswith("caddyfile.") or low.endswith(".caddyfile"):
        return "caddy", False
    if os.path.splitext(low)[1] in _NOT_SETTINGS_EXTS and parent not in _SSH_DIRS:
        return None                          # code, data or a document that only has a settings-like name
    if parent in _SSH_DIRS or fnmatch.fnmatchcase(low, _SSH_GLOB):
        return "ssh", False
    if low.endswith(".security"):           # java.security and its override files
        return "tls", False
    if low.endswith(_TLS_EXTS) or parent in _TLS_DIRS:
        return "tls", low.endswith(".cnf") or "openssl" in low
    return None


def _nginx_open(code: str) -> bool:
    """True when `code` starts an nginx ssl directive whose `;` has not come yet."""
    first = code.split(None, 1)
    return bool(first) and _NGINX.match(first[0].lower()) is not None and "=" not in code and ";" not in code


def _nginx_part(part: str) -> bool:
    """True when `part` (text between two `;`) is an nginx ssl directive."""
    first = part.split(None, 1)
    return bool(first) and _NGINX.match(first[0].lower()) is not None and "=" not in part


def _block_split(code: str) -> list[str]:
    """`code` cut at each block brace: `server { ssl_ciphers X; }` -> `server `, ` ssl_ciphers X; `, ` `.
    A brace inside a template expression or a variable stays in the value."""
    if "{" not in code and "}" not in code:
        return [code]
    spans = [m.span() for m in _TEMPLATE_SPAN.finditer(code)]
    out, start = [], 0
    for k, ch in enumerate(code):
        if ch in "{}" and not any(a <= k < b for a, b in spans):
            out.append(code[start:k])
            start = k + 1
    out.append(code[start:])
    return out


def _entries(lines: list[str], braces: bool):
    """(line number, text, kind) for each physical line, and for each block part of a line when
    `braces`. kind: "long" (over the line limit), "suppressed" (a `pq-allow` line, its code part),
    "comment" (its comment part), "blank", "code"."""
    for lineno, raw in enumerate(lines, 1):
        if len(raw) > engine._MAX_LINE:
            yield lineno, raw, "long"
        elif engine._line_is_suppressed(raw):
            yield lineno, raw.partition("#")[0], "suppressed"
        else:
            code, _hash, comment = raw.partition("#")
            if not code.strip():
                yield lineno, comment, "comment" if comment.strip() else "blank"
                continue
            for part in (_block_split(code) if braces else [code]):
                yield lineno, part, "code" if part.strip() else "blank"


def _statements(lines: list[str], result: ConfigScan, braces: bool = False):
    """Yield (first line number, text, line numbers, is_comment) for each logical statement.

    Joins a `\\` continuation and an nginx value that runs over several lines up to its `;`.
    Splits a line that holds several `;`-terminated nginx directives, and, when `braces`, a line at
    each block brace (`server { ssl_ciphers X; }`)."""
    entries = list(_entries(lines, braces))
    i, n = 0, len(entries)
    while i < n:
        lineno, code, kind = entries[i]
        i += 1
        if kind == "long":
            result.skipped_long_lines += 1
            continue
        if kind == "suppressed":
            yield lineno, code, [lineno], None      # None: a suppressed line
            continue
        if kind == "comment":
            yield lineno, code, [lineno], True
            continue
        if kind == "blank":
            continue
        nums = [lineno]
        joined = code
        want_semicolon = _nginx_open(code)
        j = i
        while j < n and len(nums) < _MAX_JOIN and entries[j][2] != "long" and (
                joined.rstrip().endswith("\\") or (want_semicolon and ";" not in joined)):
            nxt_line, nxt, nxt_kind = entries[j]
            joined = joined.rstrip().rstrip("\\") + " " + (nxt if nxt_kind in ("code", "suppressed") else "")
            if nxt_line != nums[-1]:
                nums.append(nxt_line)
            j += 1
        if want_semicolon and ";" not in joined:
            joined, nums = code, [lineno]        # no `;` within the limit: not an nginx value after all
        else:
            i = j
        parts = joined.split(";")
        if any(_nginx_part(part) for part in parts):
            for part in parts:
                if part.strip():
                    yield lineno, part, nums, False
        else:
            yield lineno, joined.rstrip().rstrip(";"), nums, False


def _scan_text(col: _Collector, text: str, full: str, kind: str, openssl_file: bool) -> None:
    parse = _ssh_statement if kind == "ssh" else _tls_statement
    start, col.no_tls13 = len(col.r.findings), []
    for lineno, statement, nums, is_comment in _statements(text.splitlines(), col.r, braces=kind == "tls"):
        loc = f"{full}:{lineno}"
        if is_comment is None:
            # a `pq-allow` line: report nothing, but record it when it HIDES a finding
            probe = _probe(col)
            if statement.strip():
                parse(probe, statement, loc, openssl_file)
            if any(f.category != "quantum-safe" for f in probe.r.findings):
                col.r.suppressed.append(loc)
            col.r.owned |= probe.r.owned
            continue
        if is_comment:
            # a commented-out directive enables nothing: own the line (so a source pattern does
            # not flag it), and emit no finding for it
            probe = _probe(col)
            parse(probe, statement, loc, openssl_file)
            col.r.owned |= probe.r.owned
            continue
        parse(col, statement, loc, openssl_file)
        if loc in col.r.owned:
            col.r.owned.update(f"{full}:{k}" for k in nums)      # every physical line of the directive
    col.require_tls13(start)


def scan_configs(pack: Pack, roots: list[str], target: str = "codebase") -> tuple[list[Finding], list[str]]:
    """Findings for the algorithm names that SSH/TLS settings files enable, plus the sorted list of
    names that no list of the pack matches (reported in the scan scope, never dropped silently)."""
    result = scan_configs_detailed(pack, roots, target)
    return result.findings, result.names


def scan_configs_detailed(pack: Pack, roots: list[str], target: str = "codebase") -> ConfigScan:
    """The full result: findings, unclassified names with their location, the directive lines the
    reader OWNS (the caller drops a source-pattern hit there: a removal such as `!RC4` is not a
    use), and the counts of everything that was not parsed."""
    result = ConfigScan(ran=bool(pack.config_algorithms))
    if not result.ran:
        return result
    col = _Collector(pack, target, result)
    for root in roots:
        rp = Path(root)
        if not rp.is_dir():
            continue
        base = len(rp.resolve().parts)
        for dirpath, dirnames, filenames in os.walk(rp.resolve(), onerror=lambda _e: None):
            if len(Path(dirpath).parts) - base >= engine._CRYPTO_MAX_DEPTH:
                dirnames[:] = []
            engine._crypto_prune(dirpath, dirnames)
            dirnames.sort()
            for fn in sorted(filenames):
                kind = _file_kind(dirpath, fn)
                if kind is None:
                    continue
                full = os.path.join(dirpath, fn)
                if os.path.islink(full):
                    continue    # e.g. sites-enabled/x -> sites-available/x: read where the file lives
                text = engine._read_text_capped(full)
                if kind[0] == "yaml":
                    # most YAML and JSON is not a TLS setting: read only a file that names a TLS key.
                    # A file the capped reader refuses is disclosed by the pattern scan.
                    if text is not None and any(m in text for m in _YAML_MARKERS):
                        result.files_read += 1
                        _scan_yaml(col, text, full)
                    continue
                if text is None:
                    result.skipped_files += 1
                    continue
                result.files_read += 1
                if kind[0] == "caddy":
                    _scan_caddy(col, text, full)
                else:
                    _scan_text(col, text, full, kind[0], kind[1])
    return result
