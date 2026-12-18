"""Recognise the tool's OWN output files in a scanned tree, so a scan does not count them as crypto.

`asc attest .`, `asc pq-scan --format sarif > scan.sarif`, `--write-baseline`, `asc migrate` and
`asc dashboard --build` all write into the tree they scan. Those files name every algorithm that
was found. Without this module the next scan reports them, and the tree digest changes on each run.

"This file is an asclepius report" must not be a cheap claim that hides crypto (CWE-693), so:

- A JSON report is accepted only when EVERY key at EVERY level is in an exact allow-list for its
  type, and EVERY string has the exact form of a string that this version of the tool writes:
  - a fixed sentence must be the fixed sentence (texts.py, risk.py, frameworks.py);
  - a finding `detail` must be one that the loaded rule pack can produce, or have the form of a
    parsed key, certificate or settings finding;
  - a pack id, a target, a version, a hash and a time each have a closed form;
  - a name has a narrow character set (no bracket, no quote), AND must not be text that a rule of
    the pack matches;
  - a path of a finding or of a scope sample must name a file that EXISTS inside the scanned tree.
    That also proves that the report belongs to this tree. A report with a made-up path, or one
    that was copied from another machine, is scanned.
- No slot takes free keys. No file with key material is accepted: a PEM block or a JWK member, in
  the raw text or in a decoded string.
- A static asset (the dashboard files, a migration scaffold) is accepted only when it is
  byte-identical to what this version of the tool writes (SHA-256).
- Every skip is disclosed by the caller: text note, JSON scope, SARIF property, signed coverage.

A report with no finding has no path to check. The closed forms of its other fields are what keeps
it from carrying text: that is why each of them is exact.

A report that another version of the tool wrote, or a report made with a different rule pack, does
not match. It is scanned like any other file. That is the safe direction.

When an output format gains a key or a sentence, add it here. `tests/test_selectors_and_own_output.py`
generates every real output and fails when one no longer passes.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from . import engine, frameworks, migrate, mitigation, profiles, report, risk, signing, status, texts

_MAX_PROPERTY = 16_384
_CATEGORIES = frozenset(("quantum-vulnerable", "quantum-weakened", "quantum-safe", "quantum-dependency"))
_ROLES = frozenset(("key-establishment", "signature", "unknown"))
_CANDIDATE_EXTS = (".json", ".sarif", "")     # "" = no extension (`asc attest -o evidence`)

# Narrow character sets. None permits a bracket, a quote, a backslash, `$`, `;` or a control
# character, so a field of these kinds cannot hold a call such as `rsa.generate_private_key(`.
_BAD = r"\x00-\x1f()\"'`<>|;${}\\"
_RE = {
    "path": re.compile(rf"[^{_BAD}]{{0,1024}}"),
    "name": re.compile(rf"[^\s{_BAD}]{{1,128}}"),
    "token": re.compile(r"[A-Za-z0-9@._+:/=,#\- ]{0,200}"),
    "pack-id": re.compile(r"[a-z0-9][a-z0-9\-]{0,63}"),
    "date": re.compile(r"(?:[0-9]{4}-[0-9][0-9]-[0-9][0-9])?"),
    "eco": re.compile(r"[a-z0-9]{0,12}"),
    "bom-ref": re.compile(r"(?:crypto|dep|cert)-[0-9]{1,6}-[a-z0-9\-]{0,160}"),
    "sha": re.compile(r"sha256:[0-9a-f]{16,64}"),
    "fingerprint": status.FINGERPRINT,
    "cert-parser": re.compile(r"(?:not installed|cryptography [0-9]{1,3}(?:\.[0-9]{1,3}){0,3}[0-9A-Za-z.+\-]{0,12})"),
    "time": re.compile(r"[0-9]{4}-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z"),
    "version": re.compile(r"[0-9]{1,4}\.[0-9]{1,4}(?:\.[0-9]{1,4})?(?:[.\-+][0-9A-Za-z.]{1,20})?"),
    "urn": re.compile(r"urn:uuid:[0-9a-f\-]{36}"),
    "rule-text": re.compile(r"asclepius quantum-[a-z]+ indicator"),
    "cwe": re.compile(r"(?:CWE-[0-9]{1,5}|external/cwe/cwe-[0-9]{1,5}|asclepius|post-quantum)"),
}
_SARIF_MESSAGE = re.compile(r"\[([a-z0-9\-]{1,64})\] (quantum-[a-z]+): (.*)", re.DOTALL)
_FILE_LINE = re.compile(r"(.+):[0-9]+\Z", re.DOTALL)
_COUNTED = re.compile(r"([0-9]+): (.*)", re.DOTALL)

# Finding details that no pack defines: parsed keys, certificates and settings.
_PROSE = r"[A-Za-z0-9 ;:/,.()*\-]{1,200}"
_DETAIL_FORMS = [re.compile(p) for p in (
    r"(?:SSH|TLS): (?:[A-Za-z0-9@._+=\-]{1,128}(?: \(selector: expands to classical key exchange\))?"
    r"|all \(includes TLSv1 and TLSv1\.1\)|finite-field DH parameters|ecdsa-sha2 \(curve from the key file\))"
    r" in [A-Za-z0-9_\- ]{1,60}",
    r"(?:X\.509 certificate|private key|PKCS#12 certificate|PKCS#12 private key|PKCS#7 certificate) "
    rf"[A-Za-z0-9\-]{{1,40}} — {_PROSE}",
    r"(?:X\.509 certificate|PKCS#12 certificate|PKCS#7 certificate) with PQ/unknown subject key but " + _PROSE,
    r"PGP (?:public|secret) key [A-Za-z0-9\-]{1,20} — Shor-breakable; plan post-quantum OpenPGP keys",
    r"(?:RSA|EC|DSA|OPENSSH|PGP|unread) key/cert material "
    r"\((?:unparsed/malformed — inspect manually|install the \[certs\] extra for key-size detail)\)",
    rf"[A-Za-z0-9@/._\-]{{1,100}} \([a-z0-9]{{1,12}}\) provides [A-Za-z0-9, /\-]{{1,160}}(?: — {_PROSE})?",
)]
_DETAIL_FIXED = frozenset((
    "PKCS#12 keystore — opaque/encrypted; classical key material likely, inspect manually",
    "PGP key material (algorithm not readable — inspect with `gpg --show-keys`)",
    "PKCS#7/CMS file — opaque; classical certificates likely, inspect with `openssl pkcs7`",
    "Java keystore (JKS/BKS) — classical key material likely; inspect with keytool",
    "private key (PEM block found, not parsed — encrypted, split or malformed; type unknown, treat as classical)",
    "certificate material (unparsed — inspect manually)",
))


@dataclass(frozen=True)
class Context:
    """What the loaded rule pack can produce (`rule name — advice` for each rule), and its patterns:
    a free string of a report must not be text that a rule matches."""
    known_details: frozenset[str]
    rules: tuple = ()
    root: str | None = None      # the scanned tree: a path of a report must name a file inside it

    def matches_a_rule(self, text: str) -> bool:
        return any(rx.search(text) for rx in self.rules)

    def algo_names(self) -> frozenset[str]:
        return frozenset(report._algo_name(d) for d in self.known_details | _DETAIL_FIXED)


_default_context: Context | None = None


def context_for(pack: Any) -> Context:
    rules = []
    for r in pack.crypto_rules:
        if any(engine._is_risky_regex(p) for p in r.patterns):
            continue
        try:
            rules.append(re.compile("|".join(f"(?:{p})" for p in r.patterns), re.IGNORECASE))
        except re.error:
            continue
    return Context(frozenset(r.name + (f" — {r.advice}" if r.advice else "") for r in pack.crypto_rules),
                   tuple(rules))


def _bundled_context() -> Context:
    global _default_context
    if _default_context is None:
        from . import packs

        _default_context = context_for(packs.load_pack(packs.bundled_packs_dir() / "pq-readiness.yaml"))
    return _default_context


def _detail_ok(value: Any, ctx: Context) -> bool:
    if not isinstance(value, str) or len(value) > 600:
        return False
    if value.endswith(engine._EMBEDDED_NOTE):
        value = value[:-len(engine._EMBEDDED_NOTE)]
    return value in ctx.known_details or value in _DETAIL_FIXED or any(f.fullmatch(value) for f in _DETAIL_FORMS)


def _path_ok(value: Any, ctx: Context) -> bool:
    """A path OUTSIDE the findings (the pack file, the policy file, the subject, an unreadable path):
    the narrow character set, and either it EXISTS or no rule of the pack matches it."""
    return (isinstance(value, str) and _RE["path"].fullmatch(value) is not None
            and (not ctx.matches_a_rule(value) or os.path.exists(value)))


def _pack_file_ok(value: Any, ctx: Context) -> bool:
    """The rule pack of a report: a path that is not a directory. The pack is normally OUTSIDE the
    scanned tree (the bundled pack), so the tree rule does not apply to it."""
    return _path_ok(value, ctx) and not os.path.isdir(value)


def _in_tree(path: str, root: str) -> bool:
    """True when `path` names a FILE that exists INSIDE `root` (no `..`, no symlink escape). A
    relative path resolves against the working directory, so it counts only when that is the tree."""
    real = os.path.realpath(path)
    return os.path.isfile(real) and real.startswith(root.rstrip(os.sep) + os.sep)


def _tree_path_ok(value: Any, ctx: Context) -> bool:
    """A path of a FINDING or of a scope sample. When the scanned tree is known, the path must name
    a file that exists inside it: that also proves that the report belongs to this tree. A report
    with a made-up path, or one that was moved from another machine, is scanned."""
    if ctx.root is None:
        return _path_ok(value, ctx)
    return isinstance(value, str) and _RE["path"].fullmatch(value) is not None and _in_tree(value, ctx.root)


def _file_line_ok(value: Any, ctx: Context) -> bool:
    m = _FILE_LINE.fullmatch(value) if isinstance(value, str) else None
    return bool(m and _tree_path_ok(m.group(1), ctx))


def _free_ok(kind: str, value: Any, ctx: Context) -> bool:
    """A name or a token: its character set, and no rule of the pack matches it."""
    return isinstance(value, str) and _RE[kind].fullmatch(value) is not None and not ctx.matches_a_rule(value)


def _counted_ok(value: str, kind: str, ctx: Context) -> bool:
    """`<n>: a, b, c` — a count and a list of names or of `file:line` locations."""
    m = _COUNTED.fullmatch(value)
    if not m:
        return False
    items = m.group(2).split(", ")
    if kind == "name":
        return all(_free_ok("name", i, ctx) for i in items)
    return all(_file_line_ok(i, ctx) for i in items)


def _risk_inputs_ok(value: Any, ctx: Context) -> bool:
    if not _valid(value, _RISK_INPUTS_SHAPE, ctx):
        return False
    horizon = value.get("horizon", {})
    cfg = risk.RiskConfig(horizon_key_establishment=horizon.get("key_establishment", 2030),
                          horizon_signature=horizon.get("signature", 2031))
    return (value.get("formula", risk.FORMULA) == risk.FORMULA and value.get("meaning", risk.MEANING) == risk.MEANING
            and value.get("horizon_source", risk._horizon_source(cfg)) == risk._horizon_source(cfg))


def _property_ok(name: str, value: Any, ctx: Context) -> bool:
    """One SARIF run property or CBOM property, by its name."""
    if not isinstance(value, str) or len(value) > _MAX_PROPERTY:
        return False
    if name == "asclepius:pack-id":
        return bool(_RE["pack-id"].fullmatch(value))
    if name == "asclepius:ecosystem":
        return bool(_RE["eco"].fullmatch(value))
    if name == "asclepius:pack-file":
        return _pack_file_ok(value, ctx)
    if name == "asclepius:pack-sha256":
        return bool(_RE["sha"].fullmatch(value))
    if name == "asclepius:pack-bundled":
        return value in ("true", "false")
    if name == "asclepius:settings-scan-complete":
        return value == "false"
    if name == "asclepius:own-reports-skipped":
        return value.isdigit()
    if name == "asclepius:unclassified-config-algorithms":
        return _counted_ok(value, "name", ctx)
    if name == "asclepius:suppressed-lines":
        return _counted_ok(value, "location", ctx)
    if name == "asclepius:risk-inputs":
        try:
            return _risk_inputs_ok(json.loads(value), ctx)
        except (ValueError, RecursionError):
            return False
    if name == "asclepius:quantum-status":
        return value in ("vulnerable", "weakened", "safe", "dependency")
    if name == "asclepius:confidence":
        return value in ("high", "low", "mixed")
    if name == "asclepius:exposure_years":
        return bool(re.fullmatch(r"-?[0-9]{1,4}", value))
    if name == "asclepius:exposure_role":
        return value in _ROLES
    if name == "asclepius:source":
        return value in ("dependency-manifest", "lock-file")
    if name == "asclepius:transitive":
        return value == "true"
    if name == "asclepius:detail":
        return _detail_ok(value, ctx)
    # a certificate asset: the form here, the value against the certificate file (_component_ok)
    if name == "asclepius:certificate-sha256":
        return bool(re.fullmatch(r"sha256:[0-9a-f]{64}", value))
    if name == "asclepius:serial":
        return bool(re.fullmatch(r"-?[0-9a-f]{1,80}", value))
    if name in ("asclepius:signature-algorithm", "asclepius:key"):
        return bool(re.fullmatch(r"[A-Za-z0-9.\-]{1,64}", value))
    if name == "asclepius:self-signed":
        return value in ("true", "false")
    if name == "asclepius:details-omitted":      # how many details a CBOM component does not list
        return bool(re.fullmatch(r"[1-9][0-9]{0,5}", value))
    return False


def _valid(value: Any, schema: Any, ctx: Context) -> bool:
    """True when `value` matches `schema` exactly. Schema forms:
    a name in _RE (a narrow string) | "detail" | "int" | "bool" | "null" | "file-line" |
    ("or", a, b) | ("enum", frozenset) | ("list", item) | ("map", {key: schema}, required_keys) |
    ("props",) a list of {name, value} | ("propmap",) a map of property name to value |
    ("unclassified",) | ("baseline",) | ("risk",) | ("controls",) | ("sarif-message",) |
    ("signer-module",) the module block of a signed statement."""
    if isinstance(schema, str):
        if schema == "path":
            return _path_ok(value, ctx)
        if schema == "pack-file":
            return _pack_file_ok(value, ctx)
        if schema in ("name", "token"):
            return _free_ok(schema, value, ctx)
        if schema in _RE:
            return isinstance(value, str) and _RE[schema].fullmatch(value) is not None
        if schema == "detail":
            return _detail_ok(value, ctx)
        if schema == "file-line":
            return _file_line_ok(value, ctx)
        if schema == "location":            # a path in the scanned tree, with an optional `:line`
            return _tree_path_ok(value, ctx) or _file_line_ok(value, ctx)
        if schema == "tree-path":
            return _tree_path_ok(value, ctx)
        if schema == "exact-elsewhere":
            return isinstance(value, str)
        if schema == "int":
            return isinstance(value, int) and not isinstance(value, bool)
        if schema == "bool":
            return isinstance(value, bool)
        return value is None                                    # "null"
    kind = schema[0]
    if kind == "or":
        return any(_valid(value, s, ctx) for s in schema[1:])
    if kind == "enum":
        return isinstance(value, str) and value in schema[1]
    if kind == "list":
        return isinstance(value, list) and all(_valid(v, schema[1], ctx) for v in value)
    if kind == "finding":       # a result finding; a certificate record must match its file
        return _valid(value, schema[1], ctx) and (
            "certificate" not in value or _certificate_ok(value["certificate"], value["location"]))
    if kind == "map":
        keys, required = schema[1], schema[2]
        return (isinstance(value, dict) and required <= set(value) and set(value) <= set(keys)
                and all(_valid(v, keys[k], ctx) for k, v in value.items()))
    if kind == "props":
        return isinstance(value, list) and all(
            isinstance(p, dict) and set(p) == {"name", "value"} and isinstance(p["name"], str)
            and _property_ok(p["name"], p["value"], ctx) for p in value)
    if kind == "propmap":
        return isinstance(value, dict) and all(isinstance(k, str) and _property_ok(k, v, ctx)
                                               for k, v in value.items())
    if kind == "unclassified":
        if not _valid(value, _map({"count": "int", "sample": ("list", "name"),
                                   "where": ("anymap",)}, ("count", "sample")), ctx):
            return False
        sample = set(value["sample"])
        return all(k in sample and _file_line_ok(v, ctx) for k, v in value.get("where", {}).items())
    if kind == "component-name":
        return isinstance(value, str) and len(value) <= 200     # checked with its component: _component_ok
    if kind == "signer-module":
        return signing.module_form(value)[0] is not None        # the rule of `asc verify`, in one place
    if kind == "anymap":
        return isinstance(value, dict) and all(isinstance(k, str) for k in value)
    if kind == "risk":
        return _risk_inputs_ok(value, ctx)
    if kind == "controls":
        rows = [c.as_dict() for controls in frameworks.CONTROLS.values() for c in controls]
        return isinstance(value, list) and all(v in rows for v in value)
    # "sarif-message": `[pack] category: detail`
    m = _SARIF_MESSAGE.fullmatch(value) if isinstance(value, str) else None
    return bool(m and m.group(2) in _CATEGORIES and _detail_ok(m.group(3), ctx))


def _records_at(location: str) -> list[dict]:
    return [report.cleaned_record(r) for r in engine.certificate_records_at(report.location_path(location))]


def _certificate_ok(record: Any, location: str) -> bool:
    """A certificate record of a result: the file at the finding's location gives the same record."""
    return isinstance(record, dict) and record in _records_at(location)


_CERT_PROPERTIES = frozenset(("asclepius:certificate-sha256", "asclepius:serial", "asclepius:signature-algorithm",
                              "asclepius:self-signed", "asclepius:key"))


def _certificate_component_ok(comp: dict) -> bool:
    """A certificate asset of a CBOM: its name, certificate properties and properties are what the
    tool derives from the file of its first occurrence, and every occurrence holds that certificate.
    (`subjectPublicKeyRef` has its form checked by the schema.)"""
    occurrences = comp.get("evidence", {}).get("occurrences") or []
    if not occurrences:
        return False
    first = occurrences[0]["location"]
    cert_props = dict(comp["cryptoProperties"].get("certificateProperties", {}))
    cert_props.pop("subjectPublicKeyRef", None)
    props = [p for p in comp.get("properties", []) if p.get("name") != "asclepius:quantum-status"]
    for rec in engine.certificate_records_at(report.location_path(first)):
        name, want_props, want = report.certificate_fields(rec, first)
        if (comp.get("name"), cert_props, props) == (name, want_props, want):
            return all(any(r["sha256"] == rec["sha256"] for r in _records_at(o["location"]))
                       for o in occurrences[1:])
    return False


def _tracking_ok(data: dict) -> bool:
    """The state, owner and note of each finding of a result are text from a status file. They are
    accepted only when the file at `tracking.path`, with the hash that the result states, gives the
    same entry for the finding's fingerprint."""
    stated = [f for f in data["findings"] if "status" in f]
    tracked = data.get("tracking")
    if tracked is None:
        return not stated
    try:
        entries, sha = status.load(tracked["path"])
    except status.StatusError:
        return False
    if sha != tracked["sha256"]:
        return False
    clean = {k: {kk: report._clean(vv) for kk, vv in v.items()} for k, v in entries.items()}
    return all(clean.get(f.get("fingerprint", "")) == f["status"] for f in stated)


def _component_ok(comp: dict, ctx: Context) -> bool:
    """The NAME of a CBOM component, by the details that the component itself states.

    A cryptographic asset lists the detail of each of its findings (`asclepius:detail`), and the
    schema accepts a detail only when the pack or a parsed form can produce it. The name must be the
    short name that the tool derives from EACH of those details. So no list of name forms exists
    that a new kind of finding can miss (a selector keyword beside a suite did: review O3).
    A library: the dependency name that starts its own detail text."""
    crypto = comp.get("cryptoProperties", {})
    if crypto.get("assetType") == "certificate":
        return set(crypto) == {"assetType", "certificateProperties"} and _certificate_component_ok(comp)
    if "certificateProperties" in crypto or any(p.get("name") in _CERT_PROPERTIES
                                                for p in comp.get("properties", [])):
        return False                         # certificate fields belong to a certificate asset only
    name = comp.get("name")
    details = [p.get("value") for p in comp.get("properties", []) if p.get("name") == "asclepius:detail"]
    if not details or not all(isinstance(d, str) for d in details):
        return False
    if comp.get("type") == "library":
        return details[0].startswith(f"{name} (")
    return all(report._algo_name(d) == name for d in details)


def _map(keys: dict[str, Any], required: tuple[str, ...] = ()) -> tuple:
    return ("map", keys, frozenset(required))


def _const(*values: str) -> tuple:
    return ("enum", frozenset(values))


# The properties that a scan writes into a SARIF run and into the CBOM metadata (cli._scan_properties).
SARIF_RUN_PROPERTIES = (
    "asclepius:pack-id", "asclepius:pack-file", "asclepius:pack-sha256", "asclepius:pack-bundled",
    "asclepius:unclassified-config-algorithms", "asclepius:settings-scan-complete",
    "asclepius:risk-inputs", "asclepius:own-reports-skipped", "asclepius:suppressed-lines")

_TARGET = _const("codebase", "certs")
_PATHS = ("list", "path")
_CAT = ("enum", _CATEGORIES)
_EXPOSURE = _map({"role": ("enum", _ROLES), "exposure_years": ("or", "int", "null")}, ("role", "exposure_years"))
_SAMPLE = _map({"count": "int", "sample": ("list", "tree-path")}, ("count", "sample"))
_LINES = _map({"count": "int", "sample": ("list", "file-line")}, ("count", "sample"))
_UNCLASSIFIED = ("unclassified",)
_RISK_INPUTS_SHAPE = _map({
    "formula": _const(risk.FORMULA), "scan_year": "int", "data_lifetime_years": "int", "migration_years": "int",
    "horizon": _map({"key_establishment": "int", "signature": "int"}),
    "overrides": ("list", _map({"path": "path", "category": _CAT, "data_lifetime_years": "int"})),
    "inputs_from": _const("tool defaults", "policy file"),
    "horizon_source": "exact-elsewhere",      # compared with the text that risk.py builds: _risk_inputs_ok
    "meaning": _const(risk.MEANING),
    "gates": "bool", "policy_file": ("or", "path", "null"), "policy_sha256": ("or", "sha", "null")})
_RISK = ("risk",)

# ONE schema for the coverage block: the attestation and a scan result carry the same block
_COVERAGE = _map({
        "excluded_dirs": ("list", ("enum", frozenset(engine._CRYPTO_SKIP_DIRS))),
        "excluded_dir_markers": ("list", ("enum", frozenset(engine._CRYPTO_SKIP_MARKERS))), "max_depth": "int",
        "scans": ("list", ("enum", frozenset(texts.SCANS))),
        "excluded_classes": ("list", ("enum", frozenset(texts.EXCLUDED_CLASSES))),
        "archives_unexamined": "int", "unreadable_paths": "int",
        "unreadable_sample": _PATHS, "note": _const(texts.COVERAGE_NOTE), "own_reports_skipped": _SAMPLE,
        "suppressed_lines": _LINES,
        "settings": _map({"scanned": "bool", "files_read": "int", "skipped_long_lines": "int",
                          "unreadable_files": "int", "truncated": "bool", "templated": "int"}),
        "unclassified_config_algorithms": _UNCLASSIFIED, "templated_settings": _LINES,
        "settings_note": _const(texts.SETTINGS_NOTE), "certificate_parser": "cert-parser"})

_CNSA = ("enum", frozenset(profiles.STATUSES))
# the count block of a report-only profile: fixed sentences, counts
_PROFILE = _map({"name": ("enum", frozenset(profiles.PROFILES)), "approved": "int", "limited": "int",
                 "not_approved": "int", "unknown": "int", "source": _const(profiles.SOURCE),
                 "note": _const(profiles.NOTE),
                 "dates": ("list", _map({"date": _const(*(d["date"] for d in profiles.DATES)),
                                         "text": _const(*(d["text"] for d in profiles.DATES))}, ("date", "text")))},
                ("name", "approved", "limited", "not_approved", "unknown", "source", "note", "dates"))

_ATTESTATION = _map({
    "schema_version": _const("3"), "tool": _const("asclepius"), "version": "version",
    "type": _const("pq-readiness-attestation"), "timestamp": "time",
    "subject": _map({"path": "path", "files_scanned": "int", "content_digest": "sha", "digest_truncated": "bool"}),
    "pack": _map({"id": "pack-id", "published": "date", "sha256": ("or", "sha", "null")}),
    "quantum_ready": "bool",
    "coverage": _COVERAGE,
    "readiness_criterion": _const(texts.READINESS_CRITERION),
    "summary": _map({"quantum_vulnerable": "int", "quantum_weakened": "int", "quantum_safe": "int"}),
    "findings": ("list", _map({"category": _CAT, "detail": "detail", "location": "location", "exposure": _EXPOSURE,
                               "cnsa": _CNSA}, ("category", "detail", "location"))),
    "profile": _PROFILE,
    "risk_inputs": _RISK, "cbom": _map({"file": "path", "sha256": "sha"}),
    "framework": ("enum", frozenset(frameworks.CONTROLS)), "controls": ("controls",),
    "plan_sections": ("list", ("enum", frozenset(frameworks.OMB_M_26_15_SECTIONS))),
    "controls_note": ("enum", frozenset(frameworks.controls_note(k) for k in frameworks.CONTROLS)),
    # a signed statement always names the module that signed it: a release form or a development form
    "signer": _map({"key_id": "sha", "algorithm": _const(signing.ALGORITHM), "module": ("signer-module",)},
                   ("algorithm", "module")),
}, ("schema_version", "tool", "version", "type", "timestamp", "subject", "pack", "quantum_ready",
    "coverage", "summary", "findings", "signer"))

_RESULT = _map({
    "tool": _const("asclepius"), "version": "version", "pack": "pack-id", "targets_scanned": ("list", _TARGET),
    "indicators_found": "int", "clean": "bool",
    "findings": ("list", ("finding", _map({
        "target": _TARGET, "severity": _const("critical", "high", "info"), "category": _CAT, "detail": "detail",
        "location": "location", "ecosystem": "eco", "pack_id": "pack-id", "confidence": _const("high", "low"),
        "relevance": _const("source", "cert", "settings", "infra", "test", "doc", "config", "data"),
        "baseline_status": _const("new", "unchanged"), "exposure": _EXPOSURE,
        "certificate": ("anymap",),        # checked against the certificate file: _certificate_ok
        "fix_type": ("enum", frozenset(engine.FIX_TYPES)), "cnsa": _CNSA, "fingerprint": "fingerprint",
        "status": ("anymap",),             # checked against the status file: _tracking_ok
        "transitive": "bool"},
        ("category", "detail", "location")))),
    # the block of the attestation, and the full list of unreadable paths (form only: a path that
    # the scan could not read cannot always be shown to exist)
    "coverage": _COVERAGE, "unreadable": _PATHS, "unreadable_truncated": "bool",
    "gating": _map({"fail_on": _const("critical", "high", "never"), "suppressed": "int",
                    "baseline": _map({"path": "path", "new": "int", "unchanged": "int", "fixed": "int"})}),
    "risk_inputs": _RISK, "pack_file": "pack-file", "pack_sha256": "sha", "ast_scan": "bool",
    "profile": _PROFILE,
    "tracking": _map({"path": "path", "sha256": "sha", "entries": "int", "open": "int", "accepted": "int",
                      "in_progress": "int", "done_but_found": "int", "not_found": "int"},
                     ("path", "sha256", "entries", "open", "accepted", "in_progress", "done_but_found", "not_found")),
}, ("tool", "version", "pack", "targets_scanned", "indicators_found", "clean", "findings"))

_CBOM = _map({
    "bomFormat": _const("CycloneDX"), "specVersion": "version", "serialNumber": "urn", "version": "int",
    "metadata": _map({
        "timestamp": "time",
        "tools": _map({"components": ("list", _map({"type": _const("application"), "name": _const("asclepius"),
                                                    "version": "version"}, ("name",)))}, ("components",)),
        "properties": ("props",)}, ("tools",)),
    "components": ("list", _map({
        "type": _const("cryptographic-asset", "library"), "bom-ref": "bom-ref", "name": ("component-name",),
        "cryptoProperties": _map({"assetType": _const("algorithm", "related-crypto-material", "certificate"),
                                  # free text from the certificate: checked against the file (_component_ok)
                                  "certificateProperties": _map({
                                      "subjectName": "exact-elsewhere", "issuerName": "exact-elsewhere",
                                      "notValidBefore": "time", "notValidAfter": "time",
                                      "subjectPublicKeyRef": "bom-ref", "certificateFormat": _const("X.509"),
                                      "certificateExtension": "eco"}),
                                  "algorithmProperties": _map({
                                      "nistQuantumSecurityLevel": "int", "parameterSetIdentifier": "token",
                                      "primitive": _const("signature", "key-agree", "pke", "kem", "hash", "mac",
                                                          "block-cipher", "stream-cipher")})}),
        "evidence": _map({"occurrences": ("list", _map({"location": "location"}))}),
        "properties": ("props",)}, ("type", "name"))),
}, ("bomFormat", "metadata", "components"))

_SARIF = _map({
    "$schema": _const("https://json.schemastore.org/sarif-2.1.0.json"), "version": _const("2.1.0"),
    "runs": ("list", _map({
        "tool": _map({"driver": _map({
            "name": _const("asclepius"), "version": "version", "informationUri": _const(report._HELP_URI),
            "rules": ("list", _map({"id": _CAT, "name": _CAT, "shortDescription": _map({"text": "rule-text"}),
                                    "helpUri": _const(report._HELP_URI),
                                    "properties": _map({"tags": ("list", "cwe"), "cwe": ("list", "cwe")})}))},
            ("name",))}, ("driver",)),
        "results": ("list", _map({
            "ruleId": _CAT, "level": _const("error", "warning", "note"),
            "message": _map({"text": ("sarif-message",)}, ("text",)),
            "properties": _map({"severity": _const("critical", "high", "info"), "target": _TARGET, "pack": "pack-id",
                                "ecosystem": "eco", "confidence": _const("high", "low"),
                                "fix_type": ("enum", frozenset(engine.FIX_TYPES)), "cnsa": _CNSA,
                                "status": ("enum", frozenset(status.STATES)),
                                "exposure_role": ("enum", _ROLES), "exposure_years": ("or", "int", "null")}),
            "baselineState": _const("new", "unchanged"),
            "partialFingerprints": _map({"asclepius/v1": "fingerprint"}, ("asclepius/v1",)),
            "locations": ("list", _map({"physicalLocation": _map({"artifactLocation": _map({"uri": "location"})})}))})),
        "properties": ("propmap",)}, ("tool", "results"))),
}, ("$schema", "version", "runs"))


# The migration plan as data (`asc migrate`, migration.json). ONLY the core has a schema: what the
# scan supplies. Every other field (advice, targets, libraries, plan sections, code samples) is
# derived, and `_is_migration` accepts a file only when the tool derives the same document again.
_PAIRS = ("list", _map({"detail": "detail", "location": "location"}, ("detail", "location")))
_MIGRATION_CORE = _map({
    "tool": _const("asclepius"), "type": _const(migrate.PLAN_TYPE), "version": "version", "path": "path",
    "framework": ("or", ("enum", frozenset(k for k in frameworks.CONTROLS if frameworks.migration_sections(k))),
                  "null"),
    "risk_inputs": _RISK, "mentions": "int",
    "profile": ("or", ("enum", frozenset(profiles.PROFILES)), "null"),
    "primitives": ("list", _map({"family": ("enum", frozenset(mitigation.FAMILIES)), "exposure": _EXPOSURE,
                                 "locations": ("list", "location"),
                                 # a plan family holds no dependency: never "upgrade"
                                 "fix_types": _map({k: "int" for k in engine.FIX_TYPES if k != "upgrade"})},
                                ("family", "exposure", "locations", "fix_types"))),
    "dependencies": _PAIRS, "tls_settings": _PAIRS,
    "inventory": ("or", _map({
        "pack_id": "pack-id", "pack_sha256": ("or", "sha", _const("no file")),
        "scans": ("list", ("enum", frozenset(texts.SCANS))),
        "excluded_classes": ("list", ("enum", frozenset(texts.EXCLUDED_CLASSES))),
        "vulnerable": "int", "weakened": "int", "safe": "int"},
        ("pack_id", "pack_sha256", "scans", "excluded_classes", "vulnerable", "weakened", "safe")), "null"),
}, ("tool", "type", "version", "path", "framework", "risk_inputs", "mentions", "primitives", "dependencies",
    "tls_settings", "inventory", "profile"))


def _score_ok(exposure: dict, inputs: dict) -> bool:
    """A score of a plan must be one that the stated inputs give for its role: the formula of risk.py
    with the default data lifetime or the lifetime of an override. No score: only for the role
    "unknown" (a weakened family)."""
    years, role = exposure["exposure_years"], exposure["role"]
    if years is None:
        return role == risk.UNKNOWN
    horizon = inputs["horizon"]["signature" if role == risk.SIGNATURE else "key_establishment"]
    lifetimes = {inputs["data_lifetime_years"], *(o["data_lifetime_years"] for o in inputs["overrides"])}
    return any(years == inputs["scan_year"] + life + inputs["migration_years"] - horizon for life in lifetimes)


def _is_migration(data: dict, ctx: Context) -> bool:
    """A plan of the tool: its core passes the exact schema, and the tool derives the SAME document
    from that core. So no field holds text that the tool did not write."""
    if data.get("type") != migrate.PLAN_TYPE:
        return False
    try:
        core = migrate.core_of(data)
        return (_valid(core, _MIGRATION_CORE, ctx) and migrate.complete(core) == data
                and all(_score_ok(p["exposure"], core["risk_inputs"]) for p in core["primitives"]))
    except (KeyError, TypeError, AttributeError, IndexError):
        return False       # not the shape of a plan: an ordinary file


def _is_baseline(data: dict, ctx: Context) -> bool:
    """A baseline file: every key is the JSON list [category, detail, location] of a finding."""
    counts = data.get("baseline_counts")
    if set(data) != {"baseline_counts"} or not isinstance(counts, dict):
        return False
    for key, n in counts.items():
        try:
            parts = json.loads(key)
        except (ValueError, RecursionError):
            return False
        if not (isinstance(n, int) and not isinstance(n, bool) and isinstance(parts, list) and len(parts) == 3
                and parts[0] in _CATEGORIES and _detail_ok(parts[1], ctx)
                and _tree_path_ok(parts[2], ctx)):
            return False
    return True


def report_kind(data: Any, ctx: Context | None = None) -> str | None:
    """"attestation" | "result" | "cbom" | "sarif" | "baseline" | "migration" when `data` matches that EXACT
    schema, else None. `ctx` names the details that the loaded pack can produce (default: the
    bundled pack)."""
    if not isinstance(data, dict):
        return None
    ctx = ctx or _bundled_context()
    if _valid(data, _ATTESTATION, ctx):
        return "attestation"
    if _valid(data, _RESULT, ctx) and _tracking_ok(data):
        return "result"
    if _valid(data, _CBOM, ctx) and all(_component_ok(c, ctx) for c in data["components"]):
        return "cbom"
    if _valid(data, _SARIF, ctx) and data["runs"]:
        return "sarif"
    if _is_baseline(data, ctx):
        return "baseline"
    if _is_migration(data, ctx):
        return "migration"
    return None


def is_own_report(data: Any, ctx: Context | None = None) -> bool:
    return report_kind(data, ctx) is not None


def _has_key_material(text: str) -> bool:
    """A PEM block or a JWK member. No output of the tool holds either, so a file that does is
    never own output, whatever its shape: a skip must not hide a key."""
    return "-----BEGIN" in text or '"kty"' in text


# The migration output (`asc migrate`): text files that quote the scanned tree, so no hash can match.
# Accepted by name AND by the exact first lines that the tool writes, and never with key material.
_PLAN_TITLES = ("# Post-Quantum Migration Plan — ", "# PQC Migration Plan — ")


def _is_migration_text(fn: str, full: str) -> bool:
    if fn not in ("MIGRATION_PLAN.md", "DEPENDENCIES.md"):
        return False
    text = engine._read_text_capped(full)
    if text is None or _has_key_material(text):
        return False
    lines = text.splitlines()
    if fn == "DEPENDENCIES.md":
        return (os.path.basename(os.path.dirname(full)) == "scaffold" and lines[:1] == ["# Dependencies to add"]
                and all(not ln or ln.startswith("- **") for ln in lines[1:]))
    if not (lines and lines[0].startswith(_PLAN_TITLES)
            and any("Generated by asclepius " in ln for ln in lines[1:6])):
        return False
    # The only code block that `asc migrate` writes holds `asclepius …` commands. A plan with any
    # other code is no longer what the tool wrote: scan it.
    in_code = False
    for ln in lines:
        if ln.startswith("```"):
            in_code = not in_code
        elif in_code and not ln.startswith("asclepius "):
            return False
    return True


def _load_report(full: str) -> Any:
    """The parsed JSON of a candidate report file, or None when it cannot be one."""
    text = engine._read_text_capped(full)
    # cheap prefilters first: most JSON files in a tree never name the tool, and are not parsed
    if text is None or _has_key_material(text) or not text.lstrip().startswith("{"):
        return None
    if "asclepius" not in text and "baseline_counts" not in text:
        return None
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    # the raw-text guard does not see a JSON escape (`\u002d----BEGIN`) or a JWK serialised INTO a
    # string: check every DECODED key and string value too
    return None if _decoded_key_material(data) else data


# A JWK member inside a STRING: `"kty":`, `'kty' :` or the escaped `\\"kty\\":`. The bare word is not
# one: the detail of the JSON Web Key rule says "JWK kty RSA/EC ..." (see tests/test_own_report_details).
_JWK_MEMBER = re.compile(r"""kty\\?["']\s*:""")


def _decoded_key_material(node: Any, depth: int = 0) -> bool:
    """A KEY inside the decoded document: a PEM header in a string, a JWK member in a string, or a
    map with the member name `kty` (an escape in the file text decodes to it). The guard looks for a
    key, not for a word: the text of a finding can name the member."""
    if depth > 64:
        return True                      # deeper than any report of the tool: not ours
    if isinstance(node, str):
        return "-----BEGIN" in node or _JWK_MEMBER.search(node) is not None
    if isinstance(node, dict):
        return "kty" in node or any(_decoded_key_material(k, depth + 1) or _decoded_key_material(v, depth + 1)
                                    for k, v in node.items())
    if isinstance(node, list):
        return any(_decoded_key_material(v, depth + 1) for v in node)
    return False


def own_report_files(root: str, exact: dict[str, frozenset[str]] | None = None,
                     ctx: Context | None = None) -> list[str]:
    """Sorted paths of the tool's own output files under `root`.

    `exact` maps a file NAME to the SHA-256 values of the static assets this version writes under
    that name (dashboard files, migration scaffolds): such a file is own output only when its bytes
    are identical. `ctx` names the finding details of the loaded pack. Same pruning and depth as the
    crypto scan."""
    rp = Path(root)
    if not rp.is_dir():
        return []
    exact = exact or {}
    ctx = replace(ctx or _bundled_context(), root=str(rp.resolve()))
    out: list[str] = []
    base = len(rp.resolve().parts)
    for dirpath, dirnames, filenames in os.walk(rp.resolve(), onerror=lambda _e: None):
        if len(Path(dirpath).parts) - base >= engine._CRYPTO_MAX_DEPTH:
            dirnames[:] = []
        engine._crypto_prune(dirpath, dirnames)
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            if fn in exact:
                if engine._sha256(full, engine._MAX_READ_BYTES) in exact[fn]:
                    out.append(full)
                continue
            if _is_migration_text(fn, full):
                out.append(full)
            elif os.path.splitext(fn)[1].lower() in _CANDIDATE_EXTS and is_own_report(_load_report(full), ctx):
                out.append(full)
    return sorted(out)


def digest_skip_paths(own_reports: list[str], ctx: Context | None = None) -> frozenset[str]:
    """What the tree digest leaves out: the own-output files, plus `<attestation>.sig` — the one
    signature file the tool writes. A `.sig` beside any other file still counts."""
    skip = set(own_reports)
    for path in own_reports:
        if os.path.splitext(path)[1].lower() in _CANDIDATE_EXTS and \
                report_kind(_load_report(path), ctx) == "attestation":
            skip.add(path + ".sig")
    return frozenset(skip)
