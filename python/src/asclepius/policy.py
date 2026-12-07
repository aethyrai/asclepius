"""CI gating: a policy file (ignore-list + fail threshold) and a baseline/diff.

- Policy lets an org suppress known/accepted findings and choose what severity fails a build.
- Baseline records a scan's findings; a later scan fails only on findings NOT in the baseline,
  so teams can ratchet down (track migration progress, block regressions) without a clean sweep.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import date, datetime
from fnmatch import fnmatch
from pathlib import Path

import yaml

from asclepius import packs
from asclepius.engine import Finding
from asclepius.risk import RiskConfig

_FAIL_LEVELS = ("critical", "high", "never")
_MATCHER_KEYS = {"category", "location", "detail"}
_MAX_BYTES = 16 * 1024 * 1024
_LINE_SUFFIX = re.compile(r":\d+$")


class PolicyError(ValueError):
    """Raised when a policy file is malformed."""


@dataclass
class Policy:
    fail_on: str = "high"               # 'critical' | 'high' | 'never'
    ignore: list[dict] = field(default_factory=list)
    risk: RiskConfig = field(default_factory=RiskConfig)   # exposure-score inputs (sorts, never gates)


_RISK_KEYS = {"data_lifetime_years", "migration_years", "horizon", "overrides"}
_HORIZON_KEYS = {"key_establishment", "signature"}
_OVERRIDE_KEYS = {"path", "category", "data_lifetime_years"}
_CATEGORIES = ("quantum-vulnerable", "quantum-dependency", "quantum-weakened", "quantum-safe")


def _int_in(value: object, name: str, lo: int, hi: int) -> int:
    # bool is an int in Python: `data_lifetime_years: true` must not read as 1
    if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
        raise PolicyError(f"risk: {name} must be an integer from {lo} to {hi}")
    return value


def _risk_config(block: object) -> RiskConfig:
    """Validate the `risk:` block. A typo must fail (exit 2), never fall back to the defaults: the
    reader of a report would take the default score for the one the policy meant."""
    if not isinstance(block, dict):
        raise PolicyError("risk must be a mapping")
    unknown = set(block) - _RISK_KEYS
    if unknown:
        raise PolicyError(f"risk: unknown key(s) {sorted(map(str, unknown))} (known: {sorted(_RISK_KEYS)})")
    default = RiskConfig()
    horizon = block.get("horizon", {})
    if not isinstance(horizon, dict) or set(horizon) - _HORIZON_KEYS:
        raise PolicyError(f"risk: horizon must be a mapping with keys {sorted(_HORIZON_KEYS)}")
    raw_overrides = block.get("overrides", [])
    if not isinstance(raw_overrides, list):
        raise PolicyError("risk: overrides must be a list")
    overrides = []
    for i, o in enumerate(raw_overrides, 1):
        where = f"overrides[{i}]"
        if not isinstance(o, dict) or set(o) - _OVERRIDE_KEYS:
            raise PolicyError(f"risk: {where} must be a mapping with keys {sorted(_OVERRIDE_KEYS)}")
        if "path" not in o and "category" not in o:
            raise PolicyError(f"risk: {where} needs 'path' or 'category'")
        if "path" in o and (not isinstance(o["path"], str) or not o["path"]):
            raise PolicyError(f"risk: {where} path must be a glob string")
        if "category" in o and o["category"] not in _CATEGORIES:
            raise PolicyError(f"risk: {where} category must be one of {_CATEGORIES}")
        if "data_lifetime_years" not in o:
            raise PolicyError(f"risk: {where} needs 'data_lifetime_years'")
        _int_in(o["data_lifetime_years"], f"{where} data_lifetime_years", 0, 100)
        overrides.append(dict(o))
    return RiskConfig(
        data_lifetime_years=_int_in(block.get("data_lifetime_years", default.data_lifetime_years),
                                    "data_lifetime_years", 0, 100),
        migration_years=_int_in(block.get("migration_years", default.migration_years), "migration_years", 0, 100),
        horizon_key_establishment=_int_in(horizon.get("key_establishment", default.horizon_key_establishment),
                                          "horizon.key_establishment", 2000, 2200),
        horizon_signature=_int_in(horizon.get("signature", default.horizon_signature),
                                  "horizon.signature", 2000, 2200),
        overrides=tuple(overrides),
        inputs_from="policy file",
    )


def find_policy() -> Path | None:
    for name in (".asclepius.yml", ".asclepius.yaml", "asclepius-policy.yml"):
        p = Path.cwd() / name
        if p.is_file():
            return p
    return None


def load_policy(path: str | Path) -> Policy:
    p = Path(path)
    try:
        if p.stat().st_size > _MAX_BYTES:
            raise PolicyError(f"policy file too large: {p}")
        text = p.read_text(encoding="utf-8")
    except OSError as e:
        raise PolicyError(f"cannot read policy {p}: {e}") from e
    try:
        data = packs.safe_load_yaml(text) or {}
    except (yaml.YAMLError, packs.PackError, RecursionError) as e:
        raise PolicyError(f"invalid policy YAML: {e}") from e
    if not isinstance(data, dict):
        raise PolicyError("policy must be a mapping")
    fail_on = str(data.get("fail_on", "high")).strip().lower()
    if fail_on not in _FAIL_LEVELS:
        raise PolicyError(f"fail_on must be one of {_FAIL_LEVELS}")
    raw_ignore = data.get("ignore") or []
    if not isinstance(raw_ignore, list):
        raise PolicyError("ignore must be a list")
    # keep only rules with at least one recognized matcher key — a rule with none would
    # otherwise match (and suppress) EVERY finding: a fail-open footgun (typo'd/comment-only rule)
    ignore = [r for r in raw_ignore if isinstance(r, dict) and (_MATCHER_KEYS & r.keys())]
    for i, r in enumerate(ignore):
        if r.get("expires"):
            try:
                _expiry_date(r["expires"])
            except ValueError:
                raise PolicyError(f"ignore rule {i + 1}: expires {r['expires']!r} is not a date "
                                  f"(use YYYY-MM-DD)") from None
    risk = _risk_config(data["risk"]) if "risk" in data else RiskConfig()
    return Policy(fail_on=fail_on, ignore=ignore, risk=risk)


def finding_key(f: Finding) -> str:
    """Stable identity for baselines. Drops the :line so a baseline survives line shifts;
    JSON-encoded so a tab/newline in detail or location can't collide with another finding."""
    return json.dumps([f.category, f.detail, _LINE_SUFFIX.sub("", f.location)])


def _expiry_date(exp: object) -> date:
    """An ignore rule's `expires`: a YAML date/datetime or an ISO `YYYY-MM-DD` string. ValueError
    otherwise — a mistyped expiry must never turn a temporary exception into a permanent one."""
    if isinstance(exp, datetime):
        return exp.date()
    if isinstance(exp, date):
        return exp
    return date.fromisoformat(str(exp).strip())


def _expired(rule: dict, today: date) -> bool:
    exp = rule.get("expires")
    if not exp:
        return False
    try:
        return _expiry_date(exp) < today
    except ValueError:
        return True  # fail closed (load_policy rejects these; this guards hand-built policies)


def _matches(rule: dict, f: Finding) -> bool:
    if not (_MATCHER_KEYS & rule.keys()):
        return False  # no recognized constraint -> match nothing (never suppress-all)
    if "category" in rule and rule["category"] != f.category:
        return False
    if "location" in rule and not fnmatch(f.location, str(rule["location"])):
        return False
    return not ("detail" in rule and str(rule["detail"]) not in f.detail)


def apply_ignore(findings: list[Finding], policy: Policy,
                 today: date | None = None) -> tuple[list[Finding], int]:
    today = today or date.today()
    active = [r for r in policy.ignore if not _expired(r, today)]
    kept, suppressed = [], 0
    for f in findings:
        if any(_matches(r, f) for r in active):
            suppressed += 1
        else:
            kept.append(f)
    return kept, suppressed


def failing(findings: list[Finding], fail_on: str) -> list[Finding]:
    if fail_on == "never":
        return []
    levels = ("critical",) if fail_on == "critical" else ("critical", "high")
    # Low-confidence findings (e.g. a regex match on a comment line) are advisory only — they are
    # still reported, but never fail a build. Use --ast or a # pq-allow note to resolve them; a real
    # call is high-confidence and still gates. Compromise findings are always high-confidence.
    return [f for f in findings if f.severity in levels and f.confidence != "low"]


def write_baseline(path: str, findings: list[Finding]) -> int:
    counts: dict[str, int] = {}
    for f in findings:
        counts[finding_key(f)] = counts.get(finding_key(f), 0) + 1
    Path(path).write_text(json.dumps({"baseline_counts": counts}, indent=2, sort_keys=True),
                          encoding="utf-8")
    return len(findings)


def read_baseline(path: str) -> dict[str, int]:
    p = Path(path)
    try:
        if p.stat().st_size > _MAX_BYTES:
            return {}
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(data, dict):
        return {}
    counts = data.get("baseline_counts")
    if isinstance(counts, dict):
        return {k: v for k, v in counts.items() if isinstance(k, str) and isinstance(v, int) and v > 0}
    keys = data.get("baseline_keys")  # back-compat with the earlier key-set format
    if isinstance(keys, list):
        return {k: 1 for k in keys if isinstance(k, str)}
    return {}


def diff(findings: list[Finding], baseline: dict[str, int]) -> tuple[list[Finding], int]:
    """Return (new findings beyond the baseline counts, count of fixed findings)."""
    new: list[Finding] = []
    seen: dict[str, int] = {}
    for f in findings:
        k = finding_key(f)
        seen[k] = seen.get(k, 0) + 1
        if seen[k] > baseline.get(k, 0):  # more occurrences than the baseline allows -> new
            new.append(f)
    fixed = sum(max(0, c - seen.get(k, 0)) for k, c in baseline.items())
    return new, fixed
