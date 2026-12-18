"""Report-only profiles: a second reading of the findings against a stricter list of algorithms.

A profile never changes a category, an exit code or `quantum_ready`. It adds a status to each
finding and a count block to the output.

CNSA 2.0 (`--profile cnsa-2.0`): the algorithm table of the NSA CNSA 2.0 FAQ Ver. 2.2 (October
2026), recorded with its quotes in docs/standards/cnsa-2.0-faq.md. The table lives here, in code that
cites the record, and not in a rule pack: a custom pack is untrusted input and must not be able to
declare an algorithm CNSA-approved.

The dates are the four of page 17 of the FAQ, quoted in the record. Ver. 2.2 has no date for each kind
of equipment, so the profile states none.
"""
from __future__ import annotations

import re

from asclepius.engine import Finding

CNSA = "cnsa-2.0"
PROFILES: tuple[str, ...] = (CNSA,)
STATUSES = ("approved", "limited", "not-approved", "unknown")
LABELS = {
    "approved": "CNSA 2.0: approved",
    "limited": "CNSA 2.0: approved for software and firmware signing only",
    "not-approved": "CNSA 2.0: not approved",
    "unknown": "CNSA 2.0: not settled by the scan",
}
SOURCE = ("NSA, CNSA 2.0 FAQ Ver. 2.2 (October 2026), table \"Commercial National Security Algorithm Suite 2.0\", "
          "pages 7 and 8; SLH-DSA page 11; dates page 17 — docs/standards/cnsa-2.0-faq.md")
# The four dates of page 17 (docs/standards/cnsa-2.0-faq.md, "The dates"). They apply to all NSS.
DATES = [
    {"date": "2027-01-01", "text": "CNSA 2.0 algorithms required in all new acquisitions for national security "
                                   "systems"},
    {"date": "2030-12-31", "text": "equipment and services that cannot support CNSA 2.0 phased out, unless granted "
                                   "an exception"},
    {"date": "2031-12-31", "text": "CNSA 2.0 algorithms mandated for use, unless otherwise noted"},
    {"date": "2035", "text": "goal: all national security systems quantum-resistant (NSM-10)"},
]
NOTE = ("Report only: the CNSA 2.0 profile does not change a category, an exit code or quantum_ready. "
        "Approved: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384 or SHA-512; LMS or XMSS for software and firmware "
        "signing only. A use in code names no parameter set, and a hybrid group is not settled by the table: "
        "both are 'not settled by the scan'.")
# The table, as targets for a migration plan (docs/standards/cnsa-2.0-faq.md, pages 7 and 8).
TARGETS = (
    ("Key establishment", "ML-KEM-1024 (FIPS 203)"),
    ("Digital signatures", "ML-DSA-87 (FIPS 204)"),
    ("Software and firmware signing", "LMS or XMSS (SP 800-208), or ML-DSA-87"),
    ("Symmetric encryption", "AES-256 (FIPS 197)"),
    ("Hashing", "SHA-384 or SHA-512 (FIPS 180-4)"),
)

_STATEFUL = re.compile(r"\b(?:LMS|HSS|XMSS)")
_NOT_IN_TABLE = re.compile(r"SLH-?DSA|SPHINCS|FN-?DSA|FALCON")      # SLH-DSA: "not part of CNSA", page 11
_CLASSICAL_PART = re.compile(r"X25519|X448|SECP|P-?256|P-?384|P-?521|NISTP|CURVE|BRAINPOOL")
_KEM = re.compile(r"ML-?KEM[-_]?(512|768|1024)")
_DSA = re.compile(r"ML-?DSA[-_]?(44|65|87)")
_SETTING = re.compile(r"(?:SSH|TLS): (.+) in [^ ]+")


def _name(detail: str) -> str:
    """The algorithm part of a finding: for `TLS: X in ssl_ecdh_curve` only X, so the directive name
    (`curve`) is never read as a classical curve."""
    m = _SETTING.fullmatch(detail)
    return (m.group(1) if m else detail).upper()


def cnsa_status(f: Finding) -> str | None:
    """approved | limited | not-approved | unknown, or None for a dependency (a library, not a use)."""
    if f.category == "quantum-dependency":
        return None
    if f.category != "quantum-safe":
        return "not-approved"            # Shor-breakable or weakened (AES-128, SHA-1): not in the table
    up = _name(f.detail)
    if _NOT_IN_TABLE.search(up):
        return "not-approved"
    if _STATEFUL.search(up):
        return "limited"
    kem, dsa = _KEM.search(up), _DSA.search(up)
    if kem:
        if kem.group(1) != "1024":
            return "not-approved"
        return "unknown" if _CLASSICAL_PART.search(up) else "approved"
    if dsa:
        return "approved" if dsa.group(1) == "87" else "not-approved"
    return "unknown"                     # a use in code: the finding names no parameter set


def status_for(profile: str | None, f: Finding) -> str | None:
    return cnsa_status(f) if profile == CNSA else None


def finding_fields(profile: str | None, f: Finding) -> dict[str, str]:
    """The profile field of one finding of an output (`cnsa`), or nothing."""
    status = status_for(profile, f)
    return {"cnsa": status} if status else {}


def block(profile: str, findings: list[Finding]) -> dict:
    """The count block of a profile for one output."""
    counts = {s: 0 for s in STATUSES}
    for f in findings:
        s = cnsa_status(f)
        if s is not None:
            counts[s] += 1
    return {"name": profile, "approved": counts["approved"], "limited": counts["limited"],
            "not_approved": counts["not-approved"], "unknown": counts["unknown"], "source": SOURCE, "note": NOTE,
            "dates": [dict(d) for d in DATES]}


def summary_line(b: dict) -> str:
    return (f"CNSA 2.0 profile (report only): {b['approved']} approved, {b['limited']} approved for software and "
            f"firmware signing only, {b['not_approved']} not approved, {b['unknown']} not settled by the scan. "
            f"Source: {b['source']}.")


def dates_line() -> str:
    return "CNSA 2.0 dates: " + "; ".join(f"{d['date']} {d['text']}" for d in DATES) + "."


def plan_section(profile: str) -> dict:
    """The derived profile part of a migration plan."""
    return {"name": profile, "source": SOURCE, "note": NOTE,
            "targets": [{"use": use, "target": target} for use, target in TARGETS],
            "dates": [dict(d) for d in DATES]}


def render_plan_section(p: dict) -> list[str]:
    out = ["\n## CNSA 2.0 profile (report only)\n", p["note"], "",
           "| Use | CNSA 2.0 target |", "|---|---|"]
    out += [f"| {t['use']} | {t['target']} |" for t in p["targets"]]
    out += ["", "| Date | CNSA 2.0 |", "|---|---|"]
    out += [f"| {d['date']} | {d['text']} |" for d in p["dates"]]
    out += ["", f"Source: {p['source']}."]
    return out
