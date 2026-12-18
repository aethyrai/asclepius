"""Generate reviewable migration artifacts from a PQ scan: a plan + scaffolding.

`asclepius migrate` builds the plan ONCE as data (`plan_data`) and writes three views of it:
migration.json (the data), MIGRATION_PLAN.md (`render_markdown`) and a scaffold/ directory (a
hybrid-wrapper skeleton per detected language + the dependencies to add). It NEVER edits your source:
every artifact is for human review.

The data has two parts. The CORE is what the scan found: the families in order, their exposure and
locations, the dependencies, the TLS settings, the inventory, the risk inputs. Everything else is
DERIVED from the core by `complete`: the advice, the targets, the libraries, the plan sections and
the code samples. So a migration.json is the tool's own output only when `complete(core_of(data))`
gives the same document again: no field takes text that the tool did not write.

Output is deterministic (no timestamps, everything sorted) so it diffs cleanly run-to-run.
"""

from __future__ import annotations

from collections import OrderedDict
from pathlib import Path

from asclepius import frameworks
from asclepius import mitigation as mit
from asclepius import profiles as prof
from asclepius.engine import ACTIONABLE_RELEVANCE, FIX_TYPES, Finding, finding_relevance, fix_type
from asclepius.report import FIX_TYPE_LABELS, _clean
from asclepius.risk import Exposure, Scorer, sort_key, summary_from_inputs

# vulnerable/weakened are migratable here; safe/dependency are handled separately.
_SEV_ORDER = {"quantum-vulnerable": 0, "quantum-weakened": 1}

_EXT = {"python": ".py", "node": ".ts", "go": ".go", "rust": ".rs", "java": ".java",
        "dotnet": ".cs", "c": ".c", "ruby": ".rb", "php": ".php", "swift": ".swift", "erlang": ".erl"}


def _group(findings: list[Finding], scorer: Scorer | None = None) -> tuple[list[dict], list[Finding]]:
    """Group actionable vulnerable/weakened findings by mitigation family; collect dependencies.

    Returns (families, deps): families ordered by exposure score (most exposed first; a family with
    no score — weakened crypto — last), then vulnerable-first, then by location count.
    """
    scorer = scorer or Scorer()
    groups: OrderedDict[str, dict] = OrderedDict()
    deps: list[Finding] = []
    for f in findings:
        if f.category == "quantum-dependency":
            if not f.transitive:         # a library that only a lock file names: inventory, not worklist
                deps.append(f)
            continue
        if f.category not in _SEV_ORDER or not _actionable(f):
            continue
        m = mit.mitigation_for(f.detail)
        if m is None:
            continue
        g = groups.get(m.family)
        if g is None:
            g = groups[m.family] = {"family": m.family, "mit": m, "exposure": Exposure("unknown", None),
                                    "sev": _SEV_ORDER[f.category], "locations": [], "languages": [],
                                    "fix_types": {}}
        kind = fix_type(f) or "code"
        g["fix_types"][kind] = g["fix_types"].get(kind, 0) + 1
        e = scorer.exposure(f)
        if sort_key(f, e)[:3] < sort_key(f, g["exposure"])[:3]:
            g["exposure"] = e            # a family is as urgent as its most exposed location
        lang = mit.language_of(f.location)
        g["locations"].append((f.location, lang))
        if lang and lang not in g["languages"]:
            g["languages"].append(lang)
    fams = sorted(groups.values(), key=lambda g: (sort_key(findings[0], g["exposure"])[:3], g["sev"],
                                                  -len(g["locations"]), g["family"]))
    for g in fams:
        g["locations"].sort()
        g["languages"].sort()
    deps.sort(key=lambda d: (d.ecosystem, d.detail))
    return fams, deps


def _comment(language: str) -> str:
    return "#" if language in ("python", "ruby", "erlang") else "//"


def scaffold_for(language: str) -> str | None:
    """A reviewable hybrid-wrapper skeleton for one language; None if no template exists."""
    kem = mit.snippet_for(language, "key-exchange")
    sig = mit.snippet_for(language, "signature")
    if not (kem or sig):
        return None
    c = _comment(language)
    lib = mit.library_for(language)
    out = [f"{c} asclepius — post-quantum migration scaffold ({language})",
           f"{c} REVIEW BEFORE USE — a starting skeleton, NOT wired into your build.",
           f"{c} Library: {lib.name}  ({lib.install}  -> {lib.manifest})",
           f"{c} Run classical + PQ in parallel during cutover, then drop the classical path.",
           ""]

    def block(title: str, snip: tuple[str, str]) -> None:
        before, after = snip
        out.append(f"{c} === {title} ===")
        out.append(f"{c} BEFORE (classical):")
        out.extend(f"{c}   " + ln for ln in before.splitlines())
        out.append(f"{c} AFTER (post-quantum):")
        out.extend(after.splitlines())
        out.append("")

    if kem:
        block("key exchange -> ML-KEM (hybrid X25519MLKEM768)", kem)
    if sig:
        block("signatures -> ML-DSA", sig)
    return "\n".join(out) + "\n"


PLAN_TYPE = "pq-migration-plan"
_CORE_KEYS = ("tool", "type", "version", "path", "framework", "risk_inputs", "primitives", "dependencies",
              "tls_settings", "inventory")
_NO_SCORE = "no score (weakened)"


def _actionable(f: Finding) -> bool:
    """A plan item: live crypto that a person can change. The kind of file must be source, a key or
    certificate, or a settings file, AND the match must be high confidence. A low-confidence match is
    a comment, a docstring or prose: the review of 2026-12-08 found 88 of 88 such matches in source
    code were not live cryptography. It stays in the plan as a mention."""
    return f.confidence != "low" and finding_relevance(f.location, f.detail) in ACTIONABLE_RELEVANCE


def _pairs(findings: list[Finding]) -> list[dict]:
    return [{"detail": _clean(f.detail), "location": _clean(f.location)} for f in findings]


def plan_data(path: str, version: str, findings: list[Finding], scorer: Scorer | None = None,
              framework: str | None = None, inventory: dict | None = None, profile: str | None = None) -> dict:
    """The migration plan as data: the source of migration.json, MIGRATION_PLAN.md and scaffold/."""
    scorer = scorer or Scorer()
    fams, deps = _group(findings, scorer)
    mentions = sum(1 for f in findings if f.category in _SEV_ORDER and not _actionable(f))
    omb = bool(frameworks.migration_sections(framework)) and inventory is not None
    tls = sorted((f for f in findings if f.detail.startswith("TLS: ")), key=lambda f: f.location)
    return complete({
        "tool": "asclepius", "type": PLAN_TYPE, "version": version, "path": _clean(path),
        "framework": (framework or "").strip().lower() if omb else None,
        "profile": profile,
        "risk_inputs": scorer.inputs(),
        "mentions": mentions,
        "primitives": [{"family": g["family"], "exposure": g["exposure"].as_dict(),
                        "locations": [_clean(loc) for loc, _lang in g["locations"]],
                        "fix_types": _ordered(g["fix_types"])} for g in fams],
        "dependencies": _pairs(deps),
        "tls_settings": _pairs(tls),
        "inventory": None if inventory is None else {**inventory, "scans": list(inventory["scans"]),
                                                     "excluded_classes": list(inventory["excluded_classes"])},
    })


def _ordered(counts: dict[str, int]) -> dict[str, int]:
    return {k: counts[k] for k in FIX_TYPES if counts.get(k)}


def core_of(data: dict) -> dict:
    """The part of a plan that the scan supplies. `complete(core_of(d)) == d` for a plan of the tool."""
    core = {k: data[k] for k in _CORE_KEYS}
    core["mentions"] = data["counts"]["mentions"]
    core["profile"] = data["profile"]["name"] if data["profile"] else None
    core["primitives"] = [{k: p[k] for k in ("family", "exposure", "locations", "fix_types")}
                          for p in data["primitives"]]
    return core


def complete(core: dict) -> dict:
    """Add each derived field to a core: the advice of the mitigation table, the libraries, the plan
    sections and the code samples. Pure: the same core gives the same plan."""
    primitives = []
    for p in core["primitives"]:
        m = mit.FAMILIES[p["family"]]
        languages = sorted({lang for lang in map(mit.language_of, p["locations"]) if lang})
        libraries = []
        for lang in (languages or [""]):
            lib = mit.library_for(lang)
            libraries.append({"language": lang, "name": lib.name, "install": lib.install, "manifest": lib.manifest})
        primitives.append({
            "family": p["family"], "exposure": p["exposure"], "locations": p["locations"],
            "fix_types": p["fix_types"], "languages": languages,
            "target": [{"kind": u.kind, "classical": u.classical, "pq_target": u.pq_target,
                        "hybrid": u.hybrid, "strong_target": u.strong_target} for u in m.usages],
            "recommendation": {"summary": m.summary, "extra": m.extra, "transition": m.transition,
                               "steps": list(m.steps), "libraries": libraries},
        })
    languages = sorted({lang for p in primitives for lang in p["languages"]})
    samples = []
    for lang in languages:
        lib = mit.library_for(lang)
        code = scaffold_for(lang)
        samples.append({"language": lang, "library": lib.name, "install": lib.install, "manifest": lib.manifest,
                        "file": f"pq_hybrid_{lang}{_EXT.get(lang, '.txt')}" if code is not None else None,
                        "code": code})
    data = {
        "tool": core["tool"], "type": core["type"], "version": core["version"], "path": core["path"],
        "framework": core["framework"], "risk_inputs": core["risk_inputs"],
        "exposure_summary": summary_from_inputs(core["risk_inputs"]),
        "counts": {"actionable": sum(len(p["locations"]) for p in primitives), "families": len(primitives),
                   "mentions": core["mentions"],
                   "fix_types": _ordered({k: sum(p["fix_types"].get(k, 0) for p in primitives) for k in FIX_TYPES})},
        "languages": languages, "primitives": primitives, "dependencies": core["dependencies"],
        "tls_settings": core["tls_settings"], "inventory": core["inventory"], "samples": samples,
    }
    data["sections"] = _omb_sections(data) if core["framework"] else []
    data["profile"] = prof.plan_section(core["profile"]) if core["profile"] else None
    return data


def _exposure_label(exposure: dict) -> str:
    return Exposure(exposure["role"], exposure["exposure_years"]).label()


def _omb_sections(d: dict) -> list[dict]:
    """The nine sections of OMB M-26-15, Appendix B, section 2: the title of the memorandum, whether
    the scan had evidence for it, and its text. The scan fills the sections it has evidence for.
    Every other section says so in plain words: a tool must not write an agency's funding estimate
    or its governance."""
    s1, s2, s3, s4, s5, s6, s7, s8, s9 = frameworks.OMB_M_26_15_SECTIONS
    inv, deps, prims = d["inventory"], d["dependencies"], d["primitives"]

    one = ["Order by exposure to harvest-now-decrypt-later, most exposed first.", d["exposure_summary"]]
    if prims:
        one += ["", "| Order | Primitive | Exposure | Locations | First location |", "|---|---|---|---|---|"]
        for i, p in enumerate(prims, 1):
            one.append(f"| {i} | {p['family']} | {_exposure_label(p['exposure']) or _NO_SCORE} | "
                       f"{len(p['locations'])} | `{p['locations'][0]}` |")
    else:
        one.append("\nNo actionable finding in the scanned scope.")
    one.append("\nThe owner must add: which systems are High Value Assets or high impact systems, and "
               "which data stays mission-sensitive in 2030 (M-26-15, section 3.C.2).")

    two = [frameworks.UNFILLED,
           "\nReference dates (docs/standards): key establishment by 2030 and digital signatures by 2031 "
           "for prioritized systems; full migration by 2035. " + mit.TRANSITION]

    three = ["Deadline: TLS 1.3 support not later than January 2, 2030 (M-26-15, Appendix A, section 4)."]
    if d["tls_settings"]:
        three.append("\nTLS settings that the scan found:\n")
        three += [f"- `{t['detail']}` ({t['location']})" for t in d["tls_settings"]]
    else:
        three.append("\nThe scan found no TLS settings file in scope.")
    three.append("\nThe timelines and milestones: " + frameworks.UNFILLED)

    four = [f"- Tool: asclepius {d['version']}, a static scan of files. Read-only, offline.",
            f"- Rule pack: {inv['pack_id']} ({inv['pack_sha256']})",
            f"- Scans run: {', '.join(inv['scans'])}",
            f"- NOT covered: {', '.join(inv['excluded_classes'])}",
            f"- Result: {inv['vulnerable']} quantum-vulnerable, {inv['weakened']} weakened, "
            f"{inv['safe']} quantum-safe, {len(deps)} dependency finding(s), {d['counts']['mentions']} mention(s) in "
            "documents and tests.",
            "- Evidence files: `asc pq-scan --format cbom` writes the Cryptographic Bill of Materials. "
            "`asc attest` writes a signed statement that seals it.",
            "\nThe owner must add: the methods for systems that a file scan does not reach (network "
            "observation, vendor attestations, hardware modules)."]

    if deps:
        six = ["Third-party libraries in the dependency manifests that bring classical cryptography:\n"]
        six += [f"- `{x['detail']}`  ({x['location']})" for x in deps]
        six.append("\nThe coordination plan with each vendor: " + frameworks.UNFILLED)
    else:
        six = [frameworks.UNFILLED]

    rows = [(s1, True, one), (s2, False, two), (s3, True, three), (s4, True, four),
            (s5, False, [frameworks.UNFILLED]), (s6, bool(deps), six)]
    rows += [(s, False, [frameworks.UNFILLED]) for s in (s7, s8, s9)]
    return [{"title": title, "filled": filled, "text": "\n".join(text)} for title, filled, text in rows]


def render_markdown(d: dict) -> str:
    """MIGRATION_PLAN.md from the plan data, as a deterministic Markdown string."""
    text = _render_omb(d) if d["sections"] else _render_plain(d)
    if d["profile"]:
        text = text.rstrip("\n") + "\n" + "\n".join(prof.render_plan_section(d["profile"])) + "\n"
    return text


def _render_omb(d: dict) -> str:
    """One `##` heading for each required section, verbatim and in the order of the memorandum."""
    out = [
        f"# PQC Migration Plan — {d['path']}\n",
        "Format: OMB Memorandum M-26-15 (June 24, 2026), Appendix B, section 2, \"Agency Migration Plan "
        "Requirements\". The section titles below are the text of the memorandum.",
        f"Generated by asclepius {d['version']} · offline, deterministic. This file is a DRAFT for the owner "
        "of the system. The scan fills the sections that it has evidence for. It does not replace the "
        "judgement of the agency.",
    ]
    for section in d["sections"]:
        out += [f"\n## {section['title']}\n", section["text"]]
    return "\n".join(out) + "\n"


def _render_plain(d: dict) -> str:
    out: list[str] = []
    prims, langs, path = d["primitives"], d["languages"], d["path"]
    out.append(f"# Post-Quantum Migration Plan — {path}\n")
    out.append(f"Generated by asclepius {d['version']} · offline, deterministic · {d['counts']['actionable']} "
               f"actionable finding(s) across {len(prims)} primitive family(ies)"
               + (f" · {len(langs)} language(s): {', '.join(langs)}" if langs else "") + ".")
    out.append("Targets follow FIPS 203 (ML-KEM, key exchange) / FIPS 204 (ML-DSA, signatures); the "
               "\"higher strength\" column is the larger parameter set of the same standard.")

    if not prims:
        out.append("\nNo actionable Shor-breakable / weakened cryptography in live source or "
                   "certificates. Nothing to migrate in the scanned scope.\n")
        return "\n".join(out)

    out.append("\n## Exposure inputs\n")
    out.append("The migration order below is by exposure to harvest-now-decrypt-later (most exposed first).")
    out.append(d["exposure_summary"])

    out.append("\n## Summary\n")
    out.append("| Primitive | Usage | Classical | → PQ target | Hybrid | Higher strength | Locations |")
    out.append("|---|---|---|---|---|---|---|")
    for p in prims:
        for u in p["target"]:
            out.append(f"| {p['family']} | {u['kind']} | {u['classical']} | {u['pq_target']} | "
                       f"{u['hybrid'] or '—'} | {u['strong_target']} | {len(p['locations'])} |")

    out.append("\n## Work by kind of change\n")
    out.append("| Kind of change | Locations |")
    out.append("|---|---|")
    for kind, n in d["counts"]["fix_types"].items():
        out.append(f"| {FIX_TYPE_LABELS[kind]} | {n} |")

    out.append("\n## Migration order\n")
    for i, p in enumerate(prims, 1):
        rec = p["recommendation"]
        label = _exposure_label(p["exposure"])
        out.append(f"### {i}. {p['family']} — {len(p['locations'])} location(s)"
                   + (f" — {label}" if label else "") + "\n")
        out.append(rec["summary"])
        out.append("\nKind of change: " + ", ".join(f"{FIX_TYPE_LABELS[k].lower()} ({n})"
                                                  for k, n in p["fix_types"].items()))
        if rec["extra"]:
            out.append(f"> {rec['extra']}")
        if rec["transition"]:
            out.append(f"\nDates: {rec['transition']}")
        out.append("\nTargets:")
        for u in p["target"]:
            hy = f" · hybrid `{u['hybrid']}`" if u["hybrid"] else ""
            out.append(f"- **{u['kind']}**: `{u['classical']}` → `{u['pq_target']}` "
                       f"(higher strength `{u['strong_target']}`){hy}")
        out.append("")
        for lib in rec["libraries"]:
            out.append(f"Library ({lib['language'] or 'any language'}): **{lib['name']}** — "
                       f"`{lib['install']}` → add to `{lib['manifest']}`")
        out.append("\nSteps:")
        for j, st in enumerate(rec["steps"], 1):
            out.append(f"{j}. {st}")
        out.append("\nLocations:")
        for loc in p["locations"]:
            lang = mit.language_of(loc)
            out.append(f"- [ ] `{loc}`" + (f" ({lang})" if lang else ""))
        out.append("")

    if d["dependencies"]:
        out.append("## Dependencies bringing classical crypto\n")
        out.append("These manifests pull in quantum-vulnerable libraries — account for them too:\n")
        for dep in d["dependencies"]:
            out.append(f"- `{dep['detail']}`  ({dep['location']})")
        out.append("")

    out.append("## Checklist\n")
    for p in prims:
        out.append(f"- [ ] **{p['family']}** — migrate {len(p['locations'])} location(s) and re-scan")
    if d["counts"]["mentions"]:
        out.append(f"- [ ] Review {d['counts']['mentions']} non-actionable mention(s) in doc/test/config "
                   "(informational)")

    out.append("\n## Re-verify\n")
    out.append("```")
    out.append(f"asclepius pq-scan {path} --write-baseline asclepius-baseline.json   # snapshot today")
    out.append(f"asclepius pq-scan {path} --baseline asclepius-baseline.json         # block new regressions")
    out.append(f"asclepius attest  {path} --secret <key.sec> --framework nist-800-53  # signed evidence")
    out.append("```")
    return "\n".join(out) + "\n"


def render_dependencies(d: dict) -> str:
    """scaffold/DEPENDENCIES.md from the samples of the plan data."""
    lines = ["# Dependencies to add\n"]
    lines += [f"- **{s['language']}**: {s['library']} — `{s['install']}` (add to `{s['manifest']}`)"
              for s in d["samples"]]
    return "\n".join(lines) + "\n"


def format_json(d: dict) -> str:
    import json

    return json.dumps(d, indent=2, ensure_ascii=False) + "\n"


def write_migration(outdir: str | Path, path: str, findings: list[Finding], version: str,
                    scorer: Scorer | None = None, framework: str | None = None,
                    inventory: dict | None = None, profile: str | None = None) -> dict:
    """Write migration.json, MIGRATION_PLAN.md and scaffold/ into outdir, all from ONE plan. Returns
    a manifest. Never touches source."""
    outdir = Path(outdir)
    data = plan_data(path, version, findings, scorer, framework, inventory, profile)
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "migration.json").write_text(format_json(data), encoding="utf-8")
    (outdir / "MIGRATION_PLAN.md").write_text(render_markdown(data), encoding="utf-8")
    written = ["MIGRATION_PLAN.md", "migration.json"]
    if data["samples"]:
        scaffold_dir = outdir / "scaffold"
        scaffold_dir.mkdir(parents=True, exist_ok=True)
        for sample in data["samples"]:
            if sample["code"] is not None:
                (scaffold_dir / sample["file"]).write_text(sample["code"], encoding="utf-8")
                written.append(f"scaffold/{sample['file']}")
        (scaffold_dir / "DEPENDENCIES.md").write_text(render_dependencies(data), encoding="utf-8")
        written.append("scaffold/DEPENDENCIES.md")
    return {"families": data["counts"]["families"], "actionable": data["counts"]["actionable"],
            "mentions": data["counts"]["mentions"], "languages": data["languages"], "deps": len(data["dependencies"]),
            "files": sorted(written)}
