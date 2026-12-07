"""Estate rollup — aggregate many `asc pq-scan --format json` outputs into one report.

Scan a fleet of hosts/repos, then roll the JSON results up into per-severity / per-category /
per-ecosystem / per-pack totals plus a post-quantum migration-progress view, so an org sees its
whole estate's exposure (and how far the PQ migration has progressed) in a single summary.

`migration_progress` is the share of the Shor-breakable-vs-post-quantum axis that is already PQ:
``safe / (vulnerable + safe)``. Grover-weakened/legacy crypto is reported separately and is NOT
in that denominator (it is non-blocking, matching the readiness attestation's `quantum_ready`).

Inputs are scan-result JSON files (semi-trusted — they may live on a shared artifact store). We
cap size/count, never crash on a hostile/malformed file, never follow symlinks out of a scanned
dir, log any bounded coverage, and fail closed (an unreadable source is NOT treated as clean).

A 0.1.0 supply-chain result (`asc scan`, removed in 0.2.0) is not post-quantum evidence. The rollup
skips it and lists it under `sources.skipped`.
"""

from __future__ import annotations

import itertools
import json
import math
import os
from collections import Counter
from pathlib import Path

from asclepius import __version__
from asclepius.report import _clean

_MAX_FILE_BYTES = 64 * 1024 * 1024     # per result file
_MAX_FILES = 100_000                   # bound the estate size we'll load
_MAX_FINDINGS = 5_000_000              # bound total findings aggregated


def _safe_int(x: object) -> int:
    """Coerce a self-reported count without crashing on a hostile type (str/list/dict/NaN/inf → 0)."""
    if isinstance(x, bool):
        return 0
    if isinstance(x, float) and not math.isfinite(x):  # json.loads accepts NaN / Infinity / 1e999
        return 0
    return int(x) if isinstance(x, (int, float)) else 0


def _load_result(path: Path) -> dict | None:
    """Load one scan-result JSON, byte-bounded; None if unreadable/not a result object.

    Reads at most `_MAX_FILE_BYTES` directly (no stat/read TOCTOU), so a file that grows or a
    crafted huge file can't blow memory.
    """
    try:
        with path.open("r", encoding="utf-8") as fh:
            text = fh.read(_MAX_FILE_BYTES + 1)
    except (OSError, ValueError):
        return None
    if len(text) > _MAX_FILE_BYTES:
        return None
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        return None
    return data


def _pack_id(data: dict) -> str:
    """The producing pack id: a string in a scan result, or `{"id": ...}` in some older results."""
    pack = data.get("pack")
    if isinstance(pack, dict):
        pack = pack.get("id")
    return pack if isinstance(pack, str) else ""


def _is_supply_chain_result(data: dict) -> bool:
    """True for a 0.1.0 `asc scan` result, decided from the result itself (never from this host).

    `asc pq-scan` writes `targets_scanned: ["codebase"]`. The removed `asc scan` wrote `["host"]` or
    `["sbom:<file>"]`, and its bash core wrote an integer count. Any other shape stays in the rollup.
    """
    targets = data.get("targets_scanned")
    if isinstance(targets, int) and not isinstance(targets, bool):
        return True
    if not isinstance(targets, list):
        return False
    return any(isinstance(t, str) and (t == "host" or t.startswith("sbom:")) for t in targets)


def _is_regular_json(f: Path, inaccessible: list[str] | None) -> bool:
    """A non-symlink regular file; an entry that can't be stat'ed is reported, not skipped silently."""
    try:
        return f.is_file() and not f.is_symlink()
    except OSError:
        if inaccessible is not None:
            inaccessible.append(str(f))
        return False


def discover(paths: list[str], inaccessible: list[str] | None = None) -> tuple[list[Path], bool]:
    """Expand inputs to a deduped, bounded file list. Returns (files, truncated).

    An input that is missing, not a regular file/dir, or can't be stat'ed/listed is appended to
    `inaccessible` (when given) instead of being dropped — the caller reports it as unreadable, so a
    host whose result is missing is never silently absent from a "clean" estate.

    A file is taken as-is; a directory contributes its (non-symlink) ``*.json`` entries. The
    `_MAX_FILES` cap is enforced *within* each directory's glob (bounded memory), and duplicates
    (same file passed twice, or a file plus its parent dir) are collapsed by resolved path so
    totals can't be inflated by overlapping arguments.
    """
    out: list[Path] = []
    seen: set[Path] = set()
    truncated = False

    def _add(f: Path) -> None:
        try:
            rp = f.resolve()
        except OSError:
            return
        if rp not in seen:
            seen.add(rp)
            out.append(f)

    for p in paths:
        if len(out) >= _MAX_FILES:
            truncated = True
            break
        pp = Path(p)
        try:
            is_dir = pp.is_dir()
            is_file = not is_dir and pp.is_file()
            if is_dir:
                with os.scandir(pp):  # glob() swallows EACCES and would yield nothing, silently
                    pass
        except OSError:
            is_dir = is_file = False
        if not (is_dir or is_file):
            if inaccessible is not None:
                inaccessible.append(p)
            continue
        if is_dir:
            remaining = _MAX_FILES - len(out)
            gen = (f for f in pp.glob("*.json") if _is_regular_json(f, inaccessible))
            batch = list(itertools.islice(gen, remaining + 1))
            if len(batch) > remaining:
                truncated = True
            for f in sorted(batch[:remaining]):
                _add(f)
        else:
            _add(pp)
    return out, truncated


def aggregate(paths: list[str]) -> dict:
    """Roll up scan results at `paths` (files and/or dirs of *.json) into one summary dict."""
    inaccessible: list[str] = []
    files, truncated = discover(paths, inaccessible)
    sources: list[dict] = []
    skipped: list[dict] = []
    unreadable: list[str] = [_clean(p) for p in inaccessible]
    by_sev: Counter[str] = Counter()
    by_cat: Counter[str] = Counter()
    by_eco: Counter[str] = Counter()
    by_pack: Counter[str] = Counter()
    baseline: Counter[str] = Counter()
    total_findings = 0
    baseline_covered = 0
    failing_indicators = 0  # critical/high AND not low-confidence — drives the fleet gate

    for f in files:
        data = _load_result(f)
        if data is None:
            unreadable.append(_clean(str(f)))
            continue
        if _is_supply_chain_result(data):
            skipped.append({"file": _clean(str(f)), "pack": _clean(_pack_id(data))})
            continue
        targets = data.get("targets_scanned")
        source = ", ".join(str(t) for t in targets) if isinstance(targets, list) and targets else str(f)
        sources.append({
            "source": _clean(source),
            "file": _clean(str(f)),
            "pack": _clean(_pack_id(data)),
            "indicators_found": _safe_int(data.get("indicators_found")),
            "clean": bool(data.get("clean", False)),
        })
        for finding in data["findings"]:
            if not isinstance(finding, dict):
                continue
            if total_findings >= _MAX_FINDINGS:
                truncated = True
                break
            total_findings += 1
            sev = _clean(str(finding.get("severity", "info")))
            by_sev[sev] += 1
            if sev in ("critical", "high") and finding.get("confidence") != "low":
                failing_indicators += 1
            by_cat[_clean(str(finding.get("category", "")))] += 1
            if finding.get("ecosystem"):
                by_eco[_clean(str(finding["ecosystem"]))] += 1
            pid = finding.get("pack_id") or _pack_id(data) or "(unattributed)"
            by_pack[_clean(str(pid))] += 1
            if finding.get("baseline_status") in ("new", "unchanged"):
                baseline[finding["baseline_status"]] += 1
                baseline_covered += 1
        else:
            continue
        break  # hit _MAX_FINDINGS — stop processing further files

    result: dict = {
        "tool": "asclepius",
        "version": __version__,
        "type": "estate-rollup",
        "sources": {
            "count": len(sources),
            "unreadable": unreadable,
            "skipped": skipped,
            "scanned": sources,
        },
        "totals": {
            "findings": total_findings,
            "truncated": truncated,
            "failing_indicators": failing_indicators,
            "by_severity": dict(by_sev.most_common()),
            "by_category": dict(by_cat.most_common()),
            "by_ecosystem": dict(by_eco.most_common()),
            "by_pack": dict(by_pack.most_common()),
        },
    }
    vuln = by_cat.get("quantum-vulnerable", 0)
    weak = by_cat.get("quantum-weakened", 0)
    safe = by_cat.get("quantum-safe", 0)
    if vuln or weak or safe:
        shor_axis = vuln + safe  # weakened (Grover/legacy) is non-blocking, excluded from the %
        result["post_quantum"] = {
            "vulnerable": vuln,
            "weakened": weak,
            "safe": safe,
            "migration_progress": round(safe / shor_axis, 4) if shor_axis else None,
        }
    if baseline:
        result["baseline"] = {
            "new": baseline.get("new", 0),
            "unchanged": baseline.get("unchanged", 0),
            "covered": baseline_covered,
            "total_findings": total_findings,
        }
    return result


def format_text(rollup: dict) -> str:
    s = rollup["sources"]
    t = rollup["totals"]
    lines = [
        f"asclepius {__version__} — estate rollup",
        f"sources        : {s['count']} scan(s)" + (f", {len(s['unreadable'])} unreadable" if s["unreadable"] else ""),
        f"total findings : {t['findings']}" + ("  (TRUNCATED — coverage capped)" if t.get("truncated") else ""),
    ]

    def block(label: str, counts: dict) -> None:
        if counts:
            lines.append(f"\n{label}:")
            lines.extend(f"  {k:24}: {v}" for k, v in counts.items())

    block("by severity", t["by_severity"])
    block("by category", t["by_category"])
    block("by ecosystem", t["by_ecosystem"])
    block("by pack", t["by_pack"])
    if "post_quantum" in rollup:
        pq = rollup["post_quantum"]
        lines.append("\npost-quantum migration:")
        lines.append(f"  vulnerable / weakened / safe : {pq['vulnerable']} / {pq['weakened']} / {pq['safe']}")
        if pq["migration_progress"] is None:
            lines.append("  migration progress           : n/a (no Shor-breakable or post-quantum assets)")
        else:
            lines.append(f"  migration progress           : {pq['migration_progress'] * 100:.1f}% "
                         "of Shor-breakable+PQ assets already PQ")
    if "baseline" in rollup:
        b = rollup["baseline"]
        lines.append(f"\nvs baseline    : {b['new']} new, {b['unchanged']} unchanged "
                     f"({b['covered']} of {b['total_findings']} findings baseline-tracked)")
    if s["unreadable"]:
        lines.append("\nunreadable sources (skipped — NOT counted, and the estate is treated as not-clean):")
        lines.extend(f"  {u}" for u in s["unreadable"])
    return "\n".join(lines)
