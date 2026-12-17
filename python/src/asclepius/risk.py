"""Exposure score: rank findings by harvest-now-decrypt-later exposure (Mosca's inequality).

    exposure_years = scan_year + data_lifetime_years + migration_years - horizon(role)

In plain words: data that is encrypted today must stay secret for `data_lifetime_years`, and the
owner needs `migration_years` to replace the algorithm. The score is the number of years by which
that point in time passes the federal migration deadline for the role. A positive score means
"years past the deadline"; the larger, the more urgent.

The deadline is a migration date for federal systems. It is NOT a date at which a quantum computer
exists: no recorded document states one. For key establishment the score is the
harvest-now-decrypt-later window (recorded traffic can be decrypted later). A recorded SIGNATURE
cannot be decrypted later; for that role `data_lifetime_years` is the time for which the signature
must stay trustworthy.

The horizon years are not ours. They come from docs/standards:
- 2030 for key establishment: OMB M-26-15 Phase 3; NIST IR 8547 page 13 (December 31, 2030).
- 2031 for digital signatures: OMB M-26-15 Phase 4; NIST IR 8547 page 13 (December 31, 2031).

`data_lifetime_years` and `migration_years` ARE ours: tool assumptions unless a policy file sets
them. Every output prints all inputs, so a reader never takes a score for a measured fact.

The score SORTS. It never changes `fail_on`, an exit code or `quantum_ready`.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from fnmatch import fnmatch

from . import mitigation
from .engine import ACTIONABLE_RELEVANCE, SETTINGS_PREFIXES, Finding, finding_relevance

KEY_ESTABLISHMENT, SIGNATURE, UNKNOWN = "key-establishment", "signature", "unknown"
_ROLE_RANK = {KEY_ESTABLISHMENT: 0, UNKNOWN: 1, SIGNATURE: 2}   # tie-break: confidentiality first
_SCORED_CATEGORIES = ("quantum-vulnerable", "quantum-dependency")
FORMULA = "exposure_years = scan_year + data_lifetime_years + migration_years - horizon(role)"
HORIZON_SOURCE = ("docs/standards: OMB M-26-15 Phases 3 and 4; NIST IR 8547 page 13 "
                  "(key establishment by December 31, 2030; digital signatures by December 31, 2031)")
# What the number is, and is not. The horizon years are federal MIGRATION DEADLINES. No recorded
# document says that a quantum computer exists at that date, so the score is not a prediction.
MEANING = ("years past the federal migration deadline: the number of years by which the data lifetime "
           "plus the migration time pass the deadline for the role. Key establishment: recorded traffic "
           "can be decrypted later, so this is the harvest-now-decrypt-later window. Signature: a recorded "
           "signature cannot be decrypted later; here data_lifetime_years is the time for which the "
           "signature must stay trustworthy. The deadline is not a date for a quantum computer.")
_DEFAULT_HORIZON = {"key establishment": 2030, "signature": 2031}
_DOCS = "OMB M-26-15, NIST IR 8547"

# SSH directives of the settings reader that select SIGNATURE algorithms (host and user keys).
_SSH_SIGNATURE_DIRECTIVES = ("hostkey", "pubkeyaccepted", "casignature", "hostbasedaccepted")
# TLS cipher-string tokens and signature-scheme names that name an AUTHENTICATION algorithm.
_TLS_SIGNATURE_NAMES = ("arsa", "aecdsa", "adss", "ecdsa", "dss", "dsa", "rsa-pss", "pss", "ed25519", "ed448")
_TLS_SIGNATURE_PREFIXES = ("rsa_pss_", "rsa_pkcs1_", "ecdsa_")


@dataclass(frozen=True)
class RiskConfig:
    data_lifetime_years: int = 10          # tool assumption, printed in every output
    migration_years: int = 5               # tool assumption, printed in every output
    horizon_key_establishment: int = 2030  # docs/standards/README.md
    horizon_signature: int = 2031          # docs/standards/README.md
    # {"path": glob, "category": str, "data_lifetime_years": int} — the first match wins
    overrides: tuple[dict, ...] = ()
    inputs_from: str = "tool defaults"     # "policy file" when a policy sets the block
    policy_file: str | None = None         # the policy file that was read, and its hash: the inputs of a
    policy_sha256: str | None = None       # signed score must be traceable (set by the CLI)


@dataclass(frozen=True)
class Exposure:
    role: str                    # "key-establishment" | "signature" | "unknown"
    exposure_years: int | None   # None for a weakened or safe finding

    def as_dict(self) -> dict:
        return {"role": self.role, "exposure_years": self.exposure_years}

    def label(self) -> str:
        """Short text for a report line, '' when there is no score."""
        return "" if self.exposure_years is None else f"exposure {self.exposure_years:+d}y {self.role}"


def current_year() -> int:
    """The UTC year: the attestation timestamp is UTC, and the two must not disagree on December 31."""
    return datetime.now(timezone.utc).year


def _settings_role(detail: str) -> str:
    """Role of a parsed settings finding: '<SSH|TLS>: <name> in <directive>'."""
    proto, _sep, rest = detail.partition(": ")
    name, _in, directive = rest.rpartition(" in ")
    name, directive = name.lower(), directive.lower()
    if proto == "SSH":
        return SIGNATURE if directive.startswith(_SSH_SIGNATURE_DIRECTIVES) else KEY_ESTABLISHMENT
    if "sigalgs" in directive or "signaturealgorithms" in directive:
        return SIGNATURE
    if name in _TLS_SIGNATURE_NAMES or name.startswith(_TLS_SIGNATURE_PREFIXES):
        return SIGNATURE
    return KEY_ESTABLISHMENT        # cipher suites, groups, DH parameters: the key exchange


def role_for(f: Finding) -> str:
    """Which horizon applies. An algorithm with BOTH uses (RSA, generic ECC) takes the worse case,
    key establishment: harvest-now-decrypt-later is a confidentiality attack. A rule that names one
    use states it in the pack (`role`), and that use wins."""
    if f.role in (SIGNATURE, KEY_ESTABLISHMENT):
        return f.role
    if f.detail.startswith(SETTINGS_PREFIXES):
        return _settings_role(f.detail)
    mit = mitigation.mitigation_for(f.detail)
    if mit is None:
        return UNKNOWN
    kinds = {u.kind for u in mit.usages}
    return SIGNATURE if kinds == {"signature"} else KEY_ESTABLISHMENT


def _path_matches(location: str, glob: str) -> bool:
    path = location.rsplit(":", 1)[0] if location.rsplit(":", 1)[-1].isdigit() else location
    return fnmatch(path, glob) or fnmatch(path, "*/" + glob)   # a scan reports absolute paths


def _lifetime(f: Finding, cfg: RiskConfig) -> int:
    for rule in cfg.overrides:
        if "category" in rule and rule["category"] != f.category:
            continue
        if "path" in rule and not _path_matches(f.location, str(rule["path"])):
            continue
        return int(rule["data_lifetime_years"])
    return cfg.data_lifetime_years


def exposure_for(f: Finding, cfg: RiskConfig, scan_year: int) -> Exposure:
    if f.category not in _SCORED_CATEGORIES:
        return Exposure(UNKNOWN, None)      # weakened and safe findings are not Shor-exposed
    role = role_for(f)
    horizon = cfg.horizon_signature if role == SIGNATURE else cfg.horizon_key_establishment
    return Exposure(role, scan_year + _lifetime(f, cfg) + cfg.migration_years - horizon)


def sort_key(f: Finding, e: Exposure) -> tuple:
    """Most exposed first. At a tie: key-establishment, unknown, signature. Inside one score and
    role: live code, certificates and settings before a mention in a document or a test, a
    high-confidence finding before a low one, a use before a declared dependency. Then location.
    A finding with no score sorts last. Only the first three fields rank a GROUP of findings."""
    if e.exposure_years is None:
        return (1, 0, 0, 0, 0, 0, f.location)
    if f.category == "quantum-dependency":
        kind = 1                         # a declared dependency: after a use, before a mention
    else:
        kind = 0 if finding_relevance(f.location, f.detail) in ACTIONABLE_RELEVANCE else 2
    return (0, -e.exposure_years, _ROLE_RANK[e.role], kind, f.confidence != "high", 0, f.location)


def _horizon_origin(cfg: RiskConfig) -> dict[str, str]:
    """Where each horizon year comes from: the recorded documents, or the policy file. A year that a
    policy sets must never carry the name of OMB or NIST."""
    actual = {"key establishment": cfg.horizon_key_establishment, "signature": cfg.horizon_signature}
    return {role: (_DOCS if year == _DEFAULT_HORIZON[role] else "policy file") for role, year in actual.items()}


def _horizon_source(cfg: RiskConfig) -> str:
    origin = _horizon_origin(cfg)
    if all(v == _DOCS for v in origin.values()):
        return HORIZON_SOURCE
    parts = [f"{role} {year}: " + ("docs/standards (OMB M-26-15, NIST IR 8547)" if origin[role] == _DOCS
                                    else "set by the policy file, not a date of OMB M-26-15 or NIST IR 8547")
             for role, year in (("key establishment", cfg.horizon_key_establishment),
                                ("signature", cfg.horizon_signature))]
    return "; ".join(parts)


def inputs_dict(cfg: RiskConfig, scan_year: int) -> dict:
    return {
        "formula": FORMULA,
        "scan_year": scan_year,
        "data_lifetime_years": cfg.data_lifetime_years,
        "migration_years": cfg.migration_years,
        "horizon": {"key_establishment": cfg.horizon_key_establishment, "signature": cfg.horizon_signature},
        "overrides": [dict(o) for o in cfg.overrides],
        "inputs_from": cfg.inputs_from,
        "horizon_source": _horizon_source(cfg),
        "policy_file": cfg.policy_file,
        "policy_sha256": cfg.policy_sha256,
        "meaning": MEANING,
        "gates": False,     # the score sorts; it never changes an exit code or quantum_ready
    }


class Scorer:
    """One (config, scan year) pair for a whole output, so every line uses the same inputs."""

    def __init__(self, cfg: RiskConfig | None = None, scan_year: int | None = None) -> None:
        self.cfg = cfg or RiskConfig()
        self.scan_year = scan_year if scan_year is not None else current_year()

    def exposure(self, f: Finding) -> Exposure:
        return exposure_for(f, self.cfg, self.scan_year)

    def sorted(self, findings: list[Finding]) -> list[Finding]:
        return sorted(findings, key=lambda f: sort_key(f, self.exposure(f)))

    def inputs(self) -> dict:
        return inputs_dict(self.cfg, self.scan_year)

    def summary_line(self) -> str:
        return summary_from_inputs(self.inputs())


def summary_from_inputs(inputs: dict) -> str:
    """The one-line statement of the score inputs, from a `risk_inputs` block: a reader of a plan file
    gets the same line as a reader of the terminal."""
    horizon = inputs["horizon"]
    kex, sig = horizon["key_establishment"], horizon["signature"]
    origin = _horizon_origin(RiskConfig(horizon_key_establishment=kex, horizon_signature=sig))
    overrides = len(inputs["overrides"])
    return (f"exposure = scan year {inputs['scan_year']} + data lifetime {inputs['data_lifetime_years']}y + "
            f"migration {inputs['migration_years']}y - horizon ({kex} key establishment "
            f"({origin['key establishment']}), {sig} signature ({origin['signature']})). "
            f"Inputs: {inputs['inputs_from']}"
            + (f", {overrides} override(s)" if overrides else "")
            + ". Positive = years past the federal migration deadline. The score sorts; it does not gate.")
