"""Render post-quantum scan results as JSON, SARIF or a CBOM."""

from __future__ import annotations

import json
import os
import re
import uuid
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any

from asclepius import __version__
from asclepius import profiles as _profiles
from asclepius import risk as _risk
from asclepius.engine import SETTINGS_PREFIXES, Finding, finding_relevance, fix_type
from asclepius.packs import Pack
from asclepius.risk import Scorer, sort_key

# Findings at these severities make a scan "fail" (exit 1). Info never does.
FAILING = ("critical", "high")

# Category → CWE identifiers, surfaced in SARIF (GitHub code-scanning reads `external/cwe/*` tags)
# so findings land in security dashboards mapped to a recognised weakness taxonomy.
_CWE = {
    "quantum-vulnerable": ["CWE-327"],            # Use of a Broken or Risky Cryptographic Algorithm
    "quantum-weakened": ["CWE-326", "CWE-328"],   # Inadequate Encryption Strength / Weak Hash
    "quantum-dependency": ["CWE-327"],
}
_HELP_URI = "https://github.com/aethyrai/asclepius"

# Neutralise terminal-display attacks in attacker-controlled strings (filenames, pack notes) before
# printing. Beyond C0/DEL (ANSI ESC, CR/LF line-spoofing) we also strip the 8-bit C1 controls
# (incl. 0x9b, the 8-bit CSI) and the Unicode bidi/zero-width characters a hostile filename can use
# to visually reorder or hide report text (e.g. U+202E RLO making "…gnp.py" render as "…yp.gnp").
_CTRL = re.compile(
    r"[\x00-\x1f\x7f-\x9f"                                    # C0 + DEL + C1 controls
    r"\u061c\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060\u2066-\u2069\ufeff]")  # bidi / zero-width


def _clean(text: str) -> str:
    return _CTRL.sub("?", text)


FIX_TYPE_LABELS = {"config": "Change a setting", "reissue": "Re-issue a certificate or key",
                   "code": "Change code", "upgrade": "Upgrade a library"}


def cleaned_record(rec: dict) -> dict:
    """A certificate record with its text cleaned for output (the text comes from the scanned tree)."""
    return {k: _clean(v) if isinstance(v, str) else v for k, v in rec.items()}


_LINE_SUFFIX = re.compile(r"(.+):[0-9]+\Z", re.DOTALL)


def location_path(location: str) -> str:
    """The file of a finding location: `path` or `path:line`."""
    m = _LINE_SUFFIX.fullmatch(location)
    return m.group(1) if m and not os.path.isfile(location) else location


def certificate_fields(rec: dict, location: str) -> tuple[str, dict[str, str], list[dict[str, str]]]:
    """The CBOM name, `certificateProperties` (without `subjectPublicKeyRef`) and properties (without
    the quantum status) of one certificate. The own-report check derives them again from the file."""
    rec = cleaned_record(rec)
    cert_props = {"subjectName": rec["subject"], "issuerName": rec["issuer"],
                  "notValidBefore": rec["not_before"], "notValidAfter": rec["not_after"],
                  "certificateFormat": "X.509"}
    ext = os.path.splitext(location_path(location))[1].lstrip(".").lower()
    if re.fullmatch(r"[a-z0-9]{1,12}", ext):
        cert_props["certificateExtension"] = ext
    props = [{"name": "asclepius:certificate-sha256", "value": rec["sha256"]},
             {"name": "asclepius:serial", "value": rec["serial"]},
             {"name": "asclepius:signature-algorithm", "value": rec["signature_algorithm"]},
             {"name": "asclepius:self-signed", "value": "true" if rec["self_signed"] else "false"},
             {"name": "asclepius:key", "value": rec["key"]}]
    return (rec["subject"][:200] or "(no subject)"), cert_props, props


def indicators(findings: Iterable[Finding]) -> list[Finding]:
    # Low-confidence findings are advisory: reported, but not counted as gating indicators, so
    # `clean` / `indicators_found` agree with the exit code (see policy.failing).
    return [f for f in findings if f.severity in FAILING and f.confidence != "low"]


def _public_gating(gating: dict) -> dict:
    """Strip internal keys (e.g. the per-finding id set) before serialising gating info."""
    pub = {k: v for k, v in gating.items() if k != "baseline"}
    if "baseline" in gating:
        pub["baseline"] = {k: v for k, v in gating["baseline"].items() if not k.startswith("_")}
    return pub


# The most unreadable paths that a result lists in full. More than this: `unreadable_truncated`.
UNREADABLE_CAP = 1000


def build_result(
    pack: Pack, findings: list[Finding], targets: list[str], coverage: dict | None = None,
    gating: dict | None = None, risk: Scorer | None = None, unreadable: list[str] | None = None,
    profile: str | None = None, status_entries: dict | None = None, tracking: dict | None = None,
) -> dict:
    """`coverage` is the block of the signed attestation (`cli._coverage_block`): the same name and
    shape, so the two cannot differ. `unreadable` is the full list of paths that the scan could not
    read (the block holds a count and a sample); it is cut at UNREADABLE_CAP, with a flag."""
    fails = indicators(findings)
    new_ids = gating.get("baseline", {}).get("_new_ids", frozenset()) if gating else frozenset()
    in_baseline_mode = bool(gating and "baseline" in gating)
    out_findings = []
    for f in findings:
        d: dict[str, Any] = {
            "target": _clean(f.target),
            "severity": f.severity,
            "category": f.category,
            "detail": _clean(f.detail),       # neutralise bidi/control from a hostile pack/filename
            "location": _clean(f.location),   # so a JSON/SARIF/CBOM consumer can't be spoofed (CWE-116)
        }
        if f.ecosystem:
            d["ecosystem"] = f.ecosystem
        if f.pack_id:
            d["pack_id"] = f.pack_id
        if f.confidence != "high":      # omitted ⇒ high (keeps existing JSON stable)
            d["confidence"] = f.confidence
        if f.certificate is not None:   # the inventory record of a parsed certificate
            d["certificate"] = cleaned_record(f.certificate)
        if f.category.startswith("quantum"):  # migration relevance: actionable source/cert vs mention
            d["relevance"] = finding_relevance(f.location, f.detail)
        if fix_type(f) is not None:      # the kind of work that removes the finding
            d["fix_type"] = fix_type(f)
        d.update(_profiles.finding_fields(profile, f))   # report only: never changes a category
        if f.fingerprint:
            d["fingerprint"] = f.fingerprint
        if f.transitive:                  # a library that only a lock file names
            d["transitive"] = True
        if status_entries and f.fingerprint in status_entries:   # a person's decision: never a gate
            d["status"] = {k: _clean(v) for k, v in status_entries[f.fingerprint].items()}
        if in_baseline_mode:
            d["baseline_status"] = "new" if id(f) in new_ids else "unchanged"
        if risk is not None:            # exposure score: sorts, never gates (see risk.py)
            d["exposure"] = risk.exposure(f).as_dict()
        out_findings.append(d)
    result: dict[str, Any] = {
        "tool": "asclepius",
        "version": __version__,
        "pack": pack.id,
        "targets_scanned": targets,
        "indicators_found": len(fails),
        "clean": len(fails) == 0,
        "findings": out_findings,
    }
    if coverage is not None:
        result["coverage"] = coverage
        paths = [_clean(p) for p in (unreadable or [])]
        result["unreadable"] = paths[:UNREADABLE_CAP]
        result["unreadable_truncated"] = len(paths) > UNREADABLE_CAP
    if gating is not None:
        result["gating"] = _public_gating(gating)
    if risk is not None:
        result["risk_inputs"] = risk.inputs()
    if profile is not None:
        result["profile"] = _profiles.block(profile, findings)
    if tracking is not None:
        result["tracking"] = {k: _clean(v) if isinstance(v, str) else v for k, v in tracking.items()}
    return result


def format_json(result: dict) -> str:
    return json.dumps(result, indent=2)


_SARIF_LEVEL = {"critical": "error", "high": "warning", "info": "note"}


def format_sarif(pack: Pack, findings: list[Finding], gating: dict | None = None,
                 properties: dict[str, str] | None = None, risk: Scorer | None = None,
                 profile: str | None = None, status_entries: dict | None = None) -> str:
    """SARIF 2.1.0 — uploadable to GitHub code-scanning."""
    new_ids = gating.get("baseline", {}).get("_new_ids", frozenset()) if gating else frozenset()
    in_baseline_mode = bool(gating and "baseline" in gating)
    categories = sorted({f.category for f in findings})
    rules = []
    for c in categories:
        cwes = _CWE.get(c, [])
        tags = ["asclepius"] + (["post-quantum"] if c.startswith("quantum") else [])
        tags += [f"external/cwe/{w.lower()}" for w in cwes]
        rule: dict[str, Any] = {
            "id": c, "name": c,
            "shortDescription": {"text": f"asclepius {c} indicator"},
            "helpUri": _HELP_URI,
            "properties": {"tags": tags},
        }
        if cwes:
            rule["properties"]["cwe"] = cwes
        rules.append(rule)
    results = []
    for f in findings:
        props: dict[str, Any] = {"severity": f.severity, "target": f.target, "pack": pack.id}
        if f.ecosystem:
            props["ecosystem"] = f.ecosystem
        if f.confidence != "high":
            props["confidence"] = f.confidence
        if fix_type(f) is not None:
            props["fix_type"] = fix_type(f)
        props.update(_profiles.finding_fields(profile, f))
        if status_entries and f.fingerprint in status_entries:
            props["status"] = status_entries[f.fingerprint]["state"]
        if risk is not None:
            e = risk.exposure(f)
            props["exposure_role"] = e.role
            props["exposure_years"] = e.exposure_years
        result: dict[str, Any] = {
            "ruleId": f.category,
            "level": _SARIF_LEVEL.get(f.severity, "note"),
            "message": {"text": _clean(f"[{pack.id}] {f.category}: {f.detail}")},
            "properties": props,
        }
        if f.fingerprint:       # GitHub code scanning matches an alert across runs by this
            result["partialFingerprints"] = {"asclepius/v1": f.fingerprint}
        if in_baseline_mode:
            result["baselineState"] = "new" if id(f) in new_ids else "unchanged"
        if f.location and ("/" in f.location or "\\" in f.location):
            result["locations"] = [
                {"physicalLocation": {"artifactLocation": {"uri": _clean(f.location)}}}
            ]
        results.append(result)
    sarif: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "asclepius",
                        "version": __version__,
                        "informationUri": "https://github.com/aethyrai/asclepius",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    if properties:   # which rule pack produced this, and what the scan could not classify
        sarif["runs"][0]["properties"] = {k: _clean(v) for k, v in properties.items()}
    return json.dumps(sarif, indent=2)


def _outside_brackets(detail: str) -> str:
    """The text of `detail` before the first ' — ' that is OUTSIDE a bracket, with each bracketed
    part removed (nested ones too). A rule name can hold ' — ' inside a bracket:
    'Elliptic-curve crypto (ECDSA/ECDH/EC — Shor-breakable) — use ML-KEM' -> 'Elliptic-curve crypto'.
    A bracket with no close takes the rest of the text. A close with no open is text.
    The dashboard has the same rule (web/model.js, algoName); one table of pairs tests the two."""
    out: list[str] = []
    depth = 0
    i = 0
    while i < len(detail):
        ch = detail[i]
        if ch == "(":
            if depth == 0:
                while out and out[-1].isspace():     # the space before a bracket goes with it
                    out.pop()
            depth += 1
        elif ch == ")" and depth:
            depth -= 1
        elif depth == 0:
            if detail.startswith(" — ", i):
                break
            out.append(ch)
        i += 1
    return "".join(out)


def _algo_name(detail: str) -> str:
    """Reduce a human finding detail to a clean algorithm identifier for the CBOM.

    'RSA (Shor-breakable) — use ML-KEM...'        -> 'RSA'
    'X.509 certificate RSA-2048 — Shor-breakable' -> 'RSA-2048'
    """
    for proto in ("SSH", "TLS"):   # a parsed settings name: 'TLS: kRSA in ssl_ciphers' -> 'kRSA (TLS setting)'
        if detail.startswith(proto + ": ") and " in " in detail:
            return f"{detail[len(proto) + 2:].rsplit(' in ', 1)[0]} ({proto} setting)"
    name = _outside_brackets(detail).strip()
    for prefix in ("X.509 certificate ", "private key "):
        if name.startswith(prefix):
            name = name[len(prefix):]
    return name.strip()


def _exposure_properties(fs: list[Finding], risk: Scorer | None) -> list[dict[str, str]]:
    """CBOM properties for the MOST exposed occurrence of one component ([] when there is no score)."""
    if risk is None:
        return []
    best = min((risk.exposure(f) for f in fs), key=lambda e: sort_key(fs[0], e)[:3])
    if best.exposure_years is None:
        return []
    return [{"name": "asclepius:exposure_years", "value": str(best.exposure_years)},
            {"name": "asclepius:exposure_role", "value": best.role}]


_MAX_COMPONENT_DETAILS = 5     # distinct finding details that one CBOM component lists


def _detail_properties(fs: list[Finding]) -> list[dict[str, str]]:
    """The distinct details of the findings of one component, sorted, at most
    _MAX_COMPONENT_DETAILS. When the list is cut, one more property states how many are not listed:
    nothing is dropped in silence. Each location is in `evidence.occurrences` in any case."""
    details = sorted({_clean(f.detail) for f in fs})
    props = [{"name": "asclepius:detail", "value": d} for d in details[:_MAX_COMPONENT_DETAILS]]
    if len(details) > _MAX_COMPONENT_DETAILS:
        props.append({"name": "asclepius:details-omitted", "value": str(len(details) - _MAX_COMPONENT_DETAILS)})
    return props


# NIST post-quantum security level of a parameter set (FIPS 203, FIPS 204, FIPS 205, SP 800-208 n/a).
_PQ_PARAMETER_SETS = (
    (re.compile(r"(?:ML-?KEM|KYBER)[-_]?(512|768|1024)"), {"512": 1, "768": 3, "1024": 5}),
    (re.compile(r"ML-?DSA[-_]?(44|65|87)"), {"44": 2, "65": 3, "87": 5}),
    (re.compile(r"DILITHIUM[-_]?([235])\b"), {"2": 2, "3": 3, "5": 5}),
    (re.compile(r"SLH-?DSA\S*?(128|192|256)"), {"128": 1, "192": 3, "256": 5}),
    (re.compile(r"(?:FN-?DSA|FALCON)[-_]?(512|1024)"), {"512": 1, "1024": 5}),
)
_KEY_AGREE = re.compile(r"ECDH|\bDHE?\b|EDH|X25519|X448|CURVE|SECP|PRIME\d|P-\d|FFDHE|BRAINPOOL|DIFFIE|"
                        r"KEY AGREEMENT|MODP|ECP\d")
_KEY_TRANSPORT = re.compile(r"\bK?RSA\b|OAEP|ENCRYPT")


def _parameter_set(up: str) -> tuple[str, int] | None:
    for rx, levels in _PQ_PARAMETER_SETS:
        m = rx.search(up)
        if m:
            return m.group(1), levels[m.group(1)]
    return None


def _known_role(f: Finding) -> str:
    """The use that the finding itself states: its rule's role, or a parsed settings directive."""
    if f.role:
        return f.role
    return _risk.role_for(f) if f.detail.startswith(SETTINGS_PREFIXES) else ""


def _algorithm_properties(name: str, category: str, fs: list[Finding]) -> dict[str, Any]:
    """CycloneDX algorithmProperties that the evidence supports, and nothing more: a value the
    findings do not settle (an RSA rule that mixes signatures and key transport) is left out."""
    up = name.upper()
    props: dict[str, Any] = {}
    primitive: str | None = None
    if category == "quantum-vulnerable":
        props["nistQuantumSecurityLevel"] = 0              # Shor-breakable at every size
        roles = {_known_role(f) for f in fs}
        if roles == {_risk.SIGNATURE}:
            primitive = "signature"
        elif roles == {_risk.KEY_ESTABLISHMENT}:
            primitive = "key-agree" if _KEY_AGREE.search(up) else "pke" if _KEY_TRANSPORT.search(up) else None
    elif category == "quantum-weakened":
        # NIST level 1 is the strength of AES-128. A broken hash or cipher is below it: level 0
        aes128 = re.search(r"AES[-_]?128", up) and not re.search(r"DES|RC[24]|MD5|SHA-?1\b", up)
        props["nistQuantumSecurityLevel"] = 1 if aes128 else 0
        stream, block = bool(re.search(r"RC4|ARCFOUR", up)), bool(re.search(r"DES|AES|BLOWFISH|CAST|CAMELLIA", up))
        if re.search(r"HMAC|UMAC", up):
            primitive = "mac"
        elif stream != block:
            primitive = "stream-cipher" if stream else "block-cipher"
        elif not (stream or block) and re.search(r"MD5|SHA-?1\b|HASH", up):
            primitive = "hash"
    else:   # quantum-safe
        param = _parameter_set(up)
        if param:
            props["nistQuantumSecurityLevel"] = param[1]
            props["parameterSetIdentifier"] = param[0]
        if re.search(r"ML-?KEM|KYBER|KEY EXCHANGE|\bKEM\b|NTRU", up):
            primitive = "kem"
        elif re.search(r"ML-?DSA|DILITHIUM|SLH-?DSA|SPHINCS|FN-?DSA|FALCON|\bLMS\b|\bHSS\b|XMSS", up):
            primitive = "signature"
    if primitive:
        props["primitive"] = primitive
    return props


def format_cbom(findings: list[Finding], properties: dict[str, str] | None = None,
                risk: Scorer | None = None) -> str:
    """CycloneDX-1.6-style Cryptographic Bill of Materials from quantum-readiness findings.

    Groups by algorithm into cryptographic-asset components with the occurrences
    (file:line) where each was found, so it feeds CBOM-aware tooling and auditors.
    """
    _STATUS = {"quantum-vulnerable": "vulnerable", "quantum-weakened": "weakened", "quantum-safe": "safe"}
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    for f in findings:
        if f.category not in _STATUS:
            continue
        asset_type = "related-crypto-material" if f.target == "certs" else "algorithm"
        # _clean the algorithm name so a hostile pack's rule name can't smuggle bidi/control into
        # the CBOM component name (consumer-rendering spoofing) — CWE-116.
        groups.setdefault((_clean(_algo_name(f.detail)), f.category, asset_type), []).append(f)

    components: list[dict[str, Any]] = []
    refs: dict[tuple[str, str, str], str] = {}
    for i, ((name, category, asset_type), fs) in enumerate(sorted(groups.items())):
        refs[(name, category, asset_type)] = f"crypto-{i}-" + re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
        crypto_props: dict[str, Any] = {"assetType": asset_type}
        algo = _algorithm_properties(name, category, fs) if asset_type == "algorithm" else {}
        if algo:
            crypto_props["algorithmProperties"] = algo
        confs = {f.confidence for f in fs}
        conf = "high" if confs == {"high"} else ("low" if confs == {"low"} else "mixed")
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": refs[(name, category, asset_type)],
            "name": name,
            "cryptoProperties": crypto_props,
            "evidence": {"occurrences": [{"location": _clean(f.location)} for f in fs]},
            "properties": [
                {"name": "asclepius:quantum-status", "value": _STATUS[category]},
                {"name": "asclepius:confidence", "value": conf},
                # the full text of the findings behind the short name: "private key" can be a block
                # that did NOT parse, and a reader of the CBOM alone must be able to tell
                *_detail_properties(fs),
                *_exposure_properties(fs, risk),
            ],
        })

    # One certificate asset for each distinct certificate (by fingerprint), linked to its key asset:
    # a team re-issues certificates one by one, and the key groups above do not say which is which.
    cert_groups: dict[str, list[Finding]] = {}
    for f in findings:
        if f.certificate is not None and f.category in _STATUS:
            cert_groups.setdefault(f.certificate["sha256"], []).append(f)
    for sha, fs in sorted(cert_groups.items()):
        first = fs[0]
        name, cert_props, props = certificate_fields(first.certificate or {}, first.location)
        key_group = (_clean(_algo_name(first.detail)), first.category,
                     "related-crypto-material" if first.target == "certs" else "algorithm")
        cert_props["subjectPublicKeyRef"] = refs[key_group]
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"cert-{len(components)}-{sha[7:23]}",
            "name": name,
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": cert_props},
            "evidence": {"occurrences": [{"location": _clean(f.location)} for f in fs]},
            "properties": [{"name": "asclepius:quantum-status", "value": _STATUS[first.category]}, *props],
        })

    # Dependency-provided crypto: libraries declared in manifests (requirements.txt, package.json, …)
    # that bring classical crypto in. Including them makes the CBOM a COMPLETE bill of materials for
    # migration planning, not just where crypto is called in source. Modeled as `library` components.
    dep_groups: dict[tuple[str, str, bool], list[Finding]] = {}
    for f in findings:
        if f.category == "quantum-dependency":
            key = (_clean(f.detail.split(" (")[0]), _clean(f.ecosystem), f.transitive)
            dep_groups.setdefault(key, []).append(f)
    base = len(components)
    for j, ((dep_name, eco, transitive), fs) in enumerate(sorted(dep_groups.items())):
        kind = "-transitive" if transitive else ""
        components.append({
            "type": "library",
            "bom-ref": f"dep-{base + j}-" + re.sub(r"[^a-z0-9]+", "-", f"{dep_name}-{eco}{kind}".lower()).strip("-"),
            "name": dep_name,
            "evidence": {"occurrences": [{"location": _clean(f.location)} for f in fs]},
            "properties": [
                {"name": "asclepius:quantum-status", "value": "dependency"},
                {"name": "asclepius:source", "value": "lock-file" if transitive else "dependency-manifest"},
                *([{"name": "asclepius:transitive", "value": "true"}] if transitive else []),
                {"name": "asclepius:ecosystem", "value": eco},
                {"name": "asclepius:detail", "value": _clean(fs[0].detail)},
                *_exposure_properties(fs, risk),
            ],
        })

    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [
                {"type": "application", "name": "asclepius", "version": __version__},
            ]},
        },
        "components": components,
    }
    if properties:   # which rule pack produced this, and what the scan could not classify
        bom["metadata"]["properties"] = [{"name": k, "value": _clean(v)} for k, v in properties.items()]
    return json.dumps(bom, indent=2)
