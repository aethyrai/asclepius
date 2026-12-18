"""Command-line interface: asc pq-scan | attest | migrate | dashboard | tui | rollup and pack tools."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import socketserver
import sys
import tempfile
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from asclepius import (
    __version__,
    configscan,
    engine,
    frameworks,
    ownreports,
    packs,
    policy,
    profiles,
    report,
    risk,
    rollup,
    signing,
    status,
    texts,
)


def _resolve_trust_key(key_arg: str | None) -> Path | None:
    """Trust public key file: --key, then $ASCLEPIUS_TRUST_KEY. No key ships with the tool.

    An explicit --key is AUTHORITATIVE: if it's given but unreadable we FAIL (PackError → exit 2),
    never silently fall back to the env var — that would downgrade the trust anchor
    the user asked to pin (a typo'd path must not hand verification to an attacker-set env var)."""
    if key_arg and not Path(key_arg).is_file():
        raise packs.PackError(f"--key not found or unreadable: {key_arg}")
    for src in (key_arg, os.environ.get("ASCLEPIUS_TRUST_KEY")):
        if src and Path(src).is_file():
            return Path(src)
    return None


def _signature_status(pack_path: Path, key_arg: str | None) -> tuple[bool, str]:
    """(ok, reason) for the ML-DSA signature at `<pack_path>.sig` under the resolved trust key."""
    pub = _resolve_trust_key(key_arg)
    if pub is None:
        return False, "no trust key (use --key or $ASCLEPIUS_TRUST_KEY)"
    sig_path = Path(str(pack_path) + ".sig")
    if not sig_path.is_file():
        return False, f"no signature ({sig_path.name})"
    try:
        ok = signing.verify(pub, pack_path.read_bytes(), sig_path.read_bytes())
    except signing.SignatureError as e:
        return False, str(e)
    return (ok, "valid") if ok else (False, "signature INVALID")


def _pattern_errors(pack: packs.Pack) -> list[str]:
    """One line for each rule pattern that the scan would DROP: the ReDoS guard rejects it, or it
    does not compile. The scan engine skips such a pattern (a hostile pack must not hang or crash
    it), so the loader must refuse the pack — a silent skip is a false clean result (CWE-636)."""
    import re

    errors: list[str] = []
    for rule in pack.crypto_rules:
        for pattern in rule.patterns:
            if engine._is_risky_regex(pattern):
                errors.append(f"rule '{rule.id}': the ReDoS guard rejects {pattern!r} "
                              "(a quantifier on a group that has a quantifier or an alternation)")
                continue
            try:
                re.compile(pattern)
            except re.error as e:
                errors.append(f"rule '{rule.id}': pattern {pattern!r} does not compile ({e})")
    return errors


def _load(pack_arg: str, *, require_signature: bool = False, key: str | None = None) -> packs.Pack:
    """Load a pack. With `require_signature`, refuse it (PackError → exit 2) unless its `.sig`
    verifies under the trust key. The bundled pack ships unsigned: the flag is for a custom pack."""
    path = packs.resolve_pack(pack_arg)
    if require_signature:
        ok, reason = _signature_status(path, key)
        if not ok:
            raise packs.PackError(f"--require-signature: {path.name}: {reason}")
    pack = packs.load_pack(path)
    rejected = _pattern_errors(pack)
    if rejected:
        # fail closed: a dropped rule finds nothing, and "nothing found" would read as clean
        raise packs.PackError(f"pack {path} has pattern(s) that cannot run:\n  - " + "\n  - ".join(rejected))
    if not (pack.crypto_rules or pack.crypto_dependencies or pack.config_algorithms):
        # fail closed: a scan with no rules finds nothing, and "nothing found" would read as clean
        raise packs.PackError(f"pack {path} has no rules: a scan with it cannot find anything")
    if not packs.is_bundled(path):
        print(f"note: using rule pack {path} (sha256:{packs.pack_sha256(path)}) — NOT the bundled pack",
              file=sys.stderr)
    return pack


def _load_for(args: argparse.Namespace) -> packs.Pack:
    return _load(args.pack, require_signature=getattr(args, "require_signature", False),
                 key=getattr(args, "key", None))


def _load_risk(args: argparse.Namespace) -> risk.RiskConfig:
    """The exposure-score inputs: the `risk:` block of --policy or of an auto-discovered policy file,
    else the tool defaults. A broken policy raises PolicyError (main → exit 2): a typo must not
    silently give the default score."""
    pol_path = getattr(args, "policy", None) or policy.find_policy()
    if not pol_path:
        return risk.RiskConfig()
    try:
        cfg = policy.load_policy(pol_path).risk
        digest = "sha256:" + hashlib.sha256(Path(pol_path).read_bytes()).hexdigest()
    except policy.PolicyError as e:
        raise policy.PolicyError(f"policy error ({pol_path}): {e}") from e
    # name the file and its hash: an auto-discovered policy in the scanned tree sets these inputs
    return replace(cfg, policy_file=str(pol_path), policy_sha256=digest)


def _check_framework(framework: str | None) -> None:
    """Raise PackError (exit 2) for a framework name with no verified control list. A typo, or a list
    that no one has read from its primary document, must not become a label in signed evidence: a
    CI job keeps the evidence and drops the note on stderr."""
    if not framework or frameworks.controls_for(framework):
        return
    known = ", ".join(sorted(frameworks.CONTROLS))
    if frameworks.is_pending(framework):
        raise packs.PackError(f"the control list for framework '{framework}' is NOT verified against its "
                              f"primary document yet, so it is not offered (available: {known})")
    raise packs.PackError(f"unknown framework '{framework}' (available: {known})")


def _stamp(findings: list, pack: packs.Pack) -> list:
    """Stamp the producing pack id onto each finding (for JSON/SARIF/aggregation)."""
    return [replace(f, pack_id=pack.id) for f in findings]


def _apply_gating(findings: list, args: argparse.Namespace, default_fail_on: str = "high"):
    """Apply policy ignore-list, baseline diff, and fail-threshold.

    Returns (kept, exit_code, gating) where `gating` is a dict the output layer uses to
    annotate machine-readable results (per-finding baseline_status, fixed count, etc.).
    """
    pol_path = getattr(args, "policy", None) or policy.find_policy()
    if pol_path:
        try:
            pol = policy.load_policy(pol_path)
        except policy.PolicyError as e:
            # a broken policy fails closed, loudly — explicit OR auto-discovered: falling back to the
            # defaults would let one typo silently switch gating off (pq-scan's default is "never")
            print(f"policy error ({pol_path}): {e}", file=sys.stderr)
            return findings, 2, {"fail_on": default_fail_on, "suppressed": 0}
    else:
        pol = policy.Policy(fail_on=default_fail_on)
    # an explicit --fail-on-vulnerable flag overrides a (possibly auto-discovered) policy's fail_on
    fail_on = "high" if getattr(args, "fail_on_vulnerable", False) else pol.fail_on
    kept, suppressed = policy.apply_ignore(findings, pol)
    gating: dict = {"fail_on": fail_on, "suppressed": suppressed}
    notes = [f"{suppressed} suppressed by policy"] if suppressed else []
    gate = kept
    if getattr(args, "write_baseline", None):
        n = policy.write_baseline(args.write_baseline, kept)
        print(f"wrote baseline: {n} finding(s) -> {args.write_baseline}", file=sys.stderr)
    elif getattr(args, "baseline", None):
        gate, fixed = policy.diff(kept, policy.read_baseline(args.baseline))
        gating["baseline"] = {
            "path": args.baseline,
            "new": len(gate),
            "unchanged": len(kept) - len(gate),
            "fixed": fixed,
            "_new_ids": frozenset(id(f) for f in gate),  # internal: per-finding annotation
        }
        notes.append(f"{len(gate)} new, {fixed} fixed vs baseline")
    if notes:
        print("gating: " + "; ".join(notes), file=sys.stderr)
    return kept, (1 if policy.failing(gate, fail_on) else 0), gating


def _add_profile_flag(p: argparse.ArgumentParser) -> None:
    p.add_argument("--profile", choices=profiles.PROFILES,
                   help="also read the findings against a stricter algorithm table (report only: it changes no "
                        f"category, exit code or quantum_ready): {', '.join(profiles.PROFILES)}")


def cmd_validate(args: argparse.Namespace) -> int:
    try:
        path = packs.resolve_pack(args.pack)  # a file path OR a bundled/installed pack id (like verify)
    except packs.PackError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    import yaml

    try:
        data = packs.safe_load_yaml(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, packs.PackError) as e:
        print(f"YAML error: {e}", file=sys.stderr)
        return 1
    errs = packs.validate_data(data)
    if not errs:
        errs = _pattern_errors(packs.from_dict(data))
    if errs:
        print(f"INVALID: {path}")
        for err in errs:
            print(f"  - {err}")
        return 1
    print(f"OK: {path} is a valid pack")
    return 0


def _create_exclusive(path: Path, data: bytes, mode: int) -> None:
    """Create `path` with `mode`; never follow or overwrite a file that exists (O_EXCL)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _write_all(files: list[tuple[Path, bytes]]) -> None:
    """Write every file or none: temp files first, then renames. On an error, remove what was
    written (partial evidence — an attestation without its signature — must not stay on disk).

    Limit: when a rename fails AFTER an earlier one replaced an OLD file, that old file is gone too.
    The result is then "none" (no evidence set), never a mixed old/new set. A temp file is created
    exclusively (O_EXCL), so a planted symlink at its name is never followed (CWE-59)."""
    temps: list[tuple[Path, Path]] = []
    placed: list[Path] = []
    try:
        for path, data in files:
            if path.is_dir():
                raise IsADirectoryError(f"output path is a directory: {path}")
            tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
            _create_exclusive(tmp, data, 0o644)
            temps.append((tmp, path))
        for tmp, path in temps:
            os.replace(tmp, path)
            placed.append(path)
    except OSError:
        for leftover in [t for t, _p in temps] + placed:
            try:
                leftover.unlink()
            except OSError:
                pass
        raise


def cmd_keygen(args: argparse.Namespace) -> int:
    # The signer program writes the two files: the secret key with mode 0600 (CWE-732). It does not
    # replace a file, and it makes the two files or no file.
    try:
        info = signing.keygen(Path(args.secret_out), Path(args.public_out))
    except signing.SignatureError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f"public key -> {args.public_out} ({signing.PUBLIC_KEY_BYTES} bytes, {signing.ALGORITHM})",
          file=sys.stderr)
    print(f"SECRET key -> {args.secret_out} ({signing.SECRET_KEY_BYTES} bytes) — keep offline and private",
          file=sys.stderr)
    print(f"made by {_module_line(info)}", file=sys.stderr)
    return 0


def _module_line(info: dict) -> str:
    """One line that names the module of the signer program, as the program stated it."""
    certificate = info["certificate"] or "no certificate: a development build"
    return f"{info['module']} {info['module_version']}, build {info['module_build']} ({certificate})"


def cmd_sign(args: argparse.Namespace) -> int:
    try:
        sig, info = signing.sign(Path(args.secret), Path(args.pack).read_bytes())
    except signing.SignatureError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    out = args.output or (str(args.pack) + ".sig")
    Path(out).write_bytes(sig)
    print(f"signed -> {out} ({len(sig)} bytes, {signing.ALGORITHM}, {_module_line(info)})", file=sys.stderr)
    return 0


_dev_allowed = signing.dev_allowed


def _stated_module(module: dict) -> str:
    """One line for the module block of a statement, in the words of the statement."""
    certificate = f"certificate {module['certificate']}" if module["certificate"] else \
        "no certificate: a development build of the signer"
    return (f"{module['name']} {module['version']}, build {module['build']}, {certificate}, "
            f"{module['program']} on {module['platform']}")


def _statement_refusal(doc: dict, *, dev_allowed: bool) -> str | None:
    """The reason that `asc verify` does not accept a statement, or None.

    Accepted: the format "3", with a module block of the release form (signing.module_form). A
    statement of an earlier format names no module. A statement of a development build is accepted
    only inside the test suite (`dev_allowed`). The signature is a separate check."""
    version = doc.get("schema_version")
    signer = doc.get("signer")
    if version != STATEMENT_FORMAT or not isinstance(signer, dict) or "module" not in signer:
        shown = version if isinstance(version, str) and version.isdigit() and len(version) < 4 else "unknown"
        return (f"this statement has the format \"{shown}\" and names no signing module: this version accepts "
                f"only a statement that names the module that signed it")
    if signer.get("algorithm") != signing.ALGORITHM:
        return f"this statement does not name the algorithm {signing.ALGORITHM}"
    form, reason = signing.module_form(signer["module"])
    if form is None:
        return reason
    if form == "development" and not dev_allowed:
        return "this statement is from a development build of the signer"
    return None


def _verify_statement(path: Path, doc: dict, *, dev_allowed: bool, cbom: str | None = None) -> int:
    """The second part of `asc verify` for a statement whose signature holds: what the statement says
    about its signer. Three things, each on its own: the signature, the stated module, and that the
    module is the signer's own statement."""
    reason = _statement_refusal(doc, dev_allowed=dev_allowed)
    if reason:
        return _not_accepted(path, reason, "statement")
    print(f"OK: {path} — valid {signing.ALGORITHM} signature"
          + (f"; CBOM {cbom} matches the signed hash" if cbom else ""))
    print("signature: valid")
    print(f"signer, as the statement says: {_stated_module(doc['signer']['module'])}")
    print("The module is the signer's own statement: the key holder wrote it, and the signature covers it. "
          "A certificate holds on a tested or vendor-affirmed operational environment. asclepius does not "
          "examine the environment of the signer.")
    return 0


def _not_accepted(path: Path, reason: str, what: str) -> int:
    """Exit 1 for a file whose signature holds and whose content is not accepted. Standard output
    says both things in one line, so a reader of that stream does not read "valid" and stop."""
    print(f"signature: valid, {what}: NOT ACCEPTED")
    print(f"FAIL: {path} — {reason}", file=sys.stderr)
    return 1


def _pack_keys() -> frozenset[str]:
    """The top-level keys of a rule pack, from the schema that ships with the tool. Never from the
    file that ASCLEPIUS_SCHEMA names: a setting of the environment must not widen what a pack is."""
    schema = packs.bundled_packs_dir().parent / "pack.schema.json"
    return frozenset(json.loads(schema.read_text(encoding="utf-8"))["properties"])


def _is_rule_pack(data: bytes) -> bool:
    """True when the bytes are a rule pack that a scan can use: they load, the pack has rules, and it
    has no top-level key that a pack does not have. The last check does not depend on the optional
    schema library: a statement with the keys of a pack added to it is not a pack."""
    try:
        raw = packs.safe_load_yaml(data.decode("utf-8"))
        pack = packs.from_dict(raw)
        allowed = _pack_keys()
    except (packs.PackError, OSError, ValueError):
        return False
    return (isinstance(raw, dict) and set(raw) <= allowed
            and bool(pack.crypto_rules or pack.crypto_dependencies or pack.config_algorithms))


def _statement_of(data: bytes) -> dict | None:
    """The bytes as a signed statement of this tool, or None for each other content."""
    try:
        doc = json.loads(data)
    except (ValueError, RecursionError):
        return None
    return doc if isinstance(doc, dict) and doc.get("type") == "pq-readiness-attestation" else None


def cmd_verify(args: argparse.Namespace) -> int:
    # `verify` checks the signature of a statement or of a rule pack: a file path first, then a pack
    # id. It runs no rule from the file, so the working directory is safe here.
    pack_path = Path(args.pack)
    if not pack_path.is_file():
        try:
            pack_path = packs.resolve_pack(args.pack)
        except packs.PackError:
            print(f"error: file not found: {args.pack!r} (not a file, and no pack by that id)", file=sys.stderr)
            return 2
    pub = _resolve_trust_key(args.key)
    if pub is None:
        print("no trust key (use --key or $ASCLEPIUS_TRUST_KEY)", file=sys.stderr)
        return 2
    sig_path = Path(args.sig) if args.sig else Path(str(pack_path) + ".sig")
    if not sig_path.is_file():
        print(f"FAIL: no signature at {sig_path}", file=sys.stderr)
        return 1
    # ONE read of the file (CWE-367). The signature is checked over these bytes, and each later
    # step judges these bytes: a file that changes during the run is not judged on unsigned text.
    data = pack_path.read_bytes()
    try:
        ok = signing.verify(pub, data, sig_path.read_bytes())
    except signing.SignatureError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if not ok:
        print(f"FAIL: {pack_path} — INVALID signature", file=sys.stderr)
        return 1
    if args.cbom:  # only AFTER the signature holds: an unsigned hash proves nothing
        code = _check_cbom(pack_path, data, Path(args.cbom))
        if code:
            return code
    # The signature holds. Now the CONTENT decides what the file is, and the file does not choose its
    # own rule: a statement that this version accepts, or a rule pack. Each other file is not
    # accepted, so a statement with a changed `type` field cannot pass as "some signed file".
    statement = _statement_of(data)
    if statement is not None:
        return _verify_statement(pack_path, statement, dev_allowed=_dev_allowed(), cbom=args.cbom)
    if not _is_rule_pack(data):
        return _not_accepted(pack_path, "this file is not a rule pack and not a statement that this version "
                                        "accepts", "file")
    print(f"OK: {pack_path} — valid {signing.ALGORITHM} signature"
          + (f"; CBOM {args.cbom} matches the signed hash" if args.cbom else ""))
    return 0


def _check_cbom(attestation_path: Path, data: bytes, cbom_path: Path) -> int:
    """0 when `cbom_path` is the inventory that the attestation seals. `data`: the bytes of the
    attestation that the signature was checked over."""
    try:
        doc = json.loads(data)
    except (ValueError, RecursionError):
        doc = None
    if not isinstance(doc, dict) or doc.get("type") != "pq-readiness-attestation":
        print(f"error: --cbom: {attestation_path} is not a PQ-readiness attestation", file=sys.stderr)
        return 2
    recorded = doc.get("cbom")
    if not isinstance(recorded, dict) or not isinstance(recorded.get("sha256"), str):
        print(f"FAIL: {attestation_path} records no CBOM (schema_version "
              f"{doc.get('schema_version')!r}) — it does not seal an inventory", file=sys.stderr)
        return 1
    try:
        actual = _sha256_tag(cbom_path.read_bytes())
    except OSError as e:
        print(f"error: cannot read --cbom {cbom_path}: {e.strerror or e}", file=sys.stderr)
        return 2
    if actual != recorded["sha256"]:
        print(f"FAIL: CBOM does not match the signed hash ({cbom_path})", file=sys.stderr)
        return 1
    return 0


def _archive_coverage_note(root: str) -> str | None:
    archives = engine.count_archives([root])
    if archives:
        return (f"note: {archives} archive(s) (.whl/.jar/.tar/…) in scope are NOT extracted — "
                "crypto inside them is not detected (a CLEAN result does not cover archive contents).")
    return None


def _require_scan_dir(path: str) -> bool:
    """Fail closed on a scan target we can't actually scan. A missing path, a file, or an unlistable
    directory used to walk nothing and report CLEAN (and `attest` signed quantum_ready: true)."""
    p = Path(path)
    if not p.exists():
        print(f"error: scan path does not exist: {path}", file=sys.stderr)
        return False
    if not p.is_dir():
        print(f"error: scan path is not a directory: {path} (point at the directory that contains it)",
              file=sys.stderr)
        return False
    try:
        with os.scandir(p):
            pass
    except OSError as e:
        print(f"error: cannot read scan path {path}: {e.strerror or e}", file=sys.stderr)
        return False
    return True


def _unreadable_note(count: int, sample: list[str]) -> str:
    shown = ", ".join(report._clean(x) for x in sample[:5]) + (" …" if count > 5 else "")
    return (f"WARNING: {count} path(s) under the scan root could not be read and were NOT scanned "
            f"(permission denied?): {shown}")


def _status_tag(entry: dict | None) -> str:
    """The state of a finding in the status file, for the text report."""
    if entry is None:
        return ""
    if entry["state"] == "done":
        return "  [status: marked done, still found]"
    owner = f", {report._clean(entry['owner'])}" if entry.get("owner") else ""
    return f"  [status: {entry['state']}{owner}]"


def _print_pq_text(pack: packs.Pack, findings: list, root: str, scorer: risk.Scorer | None = None,
                   blocked: bool = False, profile: str | None = None,
                   status_entries: dict | None = None) -> None:
    print(f"asclepius {__version__} — post-quantum readiness scan ({pack.id})")
    print(f"scanned: {root}")
    if pack.source_path:
        origin = "" if packs.is_bundled(pack.source_path) else f"  ({pack.source_path} — NOT the bundled pack)"
        print(f"rule pack: {pack.id} sha256:{packs.pack_sha256(pack.source_path)[:16]}…{origin}")
    note = _archive_coverage_note(root)
    if not findings and blocked:
        # never the clean sentence beside "cannot certify": part of the scope is unknown
        print("\nNOT CERTIFIED: no finding, but part of the scope could not be read or classified "
              "(see the notes). This is not a clean result.")
        if note:
            print(note)
        return
    if not findings:
        print("\nno quantum-vulnerable cryptography found in scanned scope.")
        if note:  # most important here — a CLEAN result must not hide an unexamined archive
            print(note)
        return
    tags = {"quantum-vulnerable": "VULNERABLE", "quantum-weakened": "weakened ",
            "quantum-safe": "PQ-SAFE  ", "quantum-dependency": "dep-crypto"}
    scorer = scorer or risk.Scorer()
    scored = False
    # most exposed first (the exposure score); findings with no score follow, by category
    for f in sorted(scorer.sorted(findings), key=lambda x: scorer.exposure(x).exposure_years is None
                    and (1, x.category != "quantum-weakened", x.category) or (0,)):
        tag = tags.get(f.category, "weakened ")
        conf = "" if f.confidence == "high" else f"  [{f.confidence}-confidence]"
        label = scorer.exposure(f).label()
        scored = scored or bool(label)
        status = profiles.status_for(profile, f)
        print(f"  [{tag}] {report._clean(f.detail)}  ({report._clean(f.location)}){conf}"
              + (f"  [{label}]" if label else "") + (f"  [{profiles.LABELS[status]}]" if status else "")
              + _status_tag((status_entries or {}).get(f.fingerprint)))
    vuln = sum(1 for f in findings if f.category == "quantum-vulnerable")
    weak = sum(1 for f in findings if f.category == "quantum-weakened")
    safe = sum(1 for f in findings if f.category == "quantum-safe")
    dep = sum(1 for f in findings if f.category == "quantum-dependency")
    extra = (f" + {safe} already PQ-safe" if safe else "") + (f" + {dep} crypto dependency(ies)" if dep else "")
    print(f"\nsummary: {vuln} Shor-breakable + {weak} weakened{extra} crypto usage(s)")
    print("plan migration to ML-KEM (FIPS 203, key exchange) / ML-DSA (FIPS 204, signatures).")
    if profile is not None:
        print(profiles.summary_line(profiles.block(profile, findings)))
        print(profiles.dates_line())
    if scored:
        print(scorer.summary_line())
    if note:
        print(note)


def _pq_findings(pack: packs.Pack, path: str, *, ast: bool = False) -> list:
    """The findings of `_pq_scan` (see there)."""
    return _pq_scan(pack, path, ast=ast)[0]


_EXCLUDED_CLASSES = list(texts.EXCLUDED_CLASSES)


def _scans_run(cs: configscan.ConfigScan) -> list[str]:
    return [s for s in texts.SCANS if cs.ran or s != "SSH/TLS settings"]


_SETTINGS_NOTE = texts.SETTINGS_NOTE


def _certificate_parser() -> str:
    """Which library read the certificates and keys: without it, a key is reported with no type or
    size, and a reader of signed evidence must be able to tell a parsed result from a guessed one."""
    try:
        import cryptography

        return f"cryptography {cryptography.__version__}"
    except ImportError:
        return "not installed"


def _unclassified_scope(cs: configscan.ConfigScan) -> dict:
    sample = cs.names[:10]
    return {"count": len(cs.unknown), "sample": sample, "where": {n: cs.unknown[n] for n in sample}}


def _settings_notes(cs: configscan.ConfigScan) -> list[str]:
    """Human note lines for everything the settings reader could not classify or did not parse."""
    notes: list[str] = []
    if cs.unknown:
        names = cs.names
        shown = ", ".join(f"{n} ({cs.unknown[n]})" for n in names[:10])
        more = "" if len(names) <= 10 else f" (+{len(names) - 10} more)"
        notes.append(f"note: {len(names)} algorithm name(s) in SSH/TLS settings are not in the rule pack "
                     f"and are NOT classified: {report._clean(shown)}{more}")
    if cs.templated:
        more = "" if len(cs.templated) <= 10 else f" (+{len(cs.templated) - 10} more)"
        notes.append(f"note: {len(cs.templated)} settings directive(s) take their value from a template — the "
                     f"algorithm names are NOT in the file and are NOT classified: "
                     f"{report._clean(', '.join(cs.templated[:10]))}{more}")
    if cs.skipped_long_lines:
        notes.append(f"note: {cs.skipped_long_lines} over-long line(s) in settings files were NOT parsed")
    if cs.skipped_files:
        notes.append(f"note: {cs.skipped_files} settings file(s) could not be read and were NOT parsed")
    if cs.truncated:
        notes.append("note: the settings scan hit a size cap — its findings are NOT complete")
    if cs.suppressed:
        n = len(cs.suppressed)
        more = "" if n <= 10 else f" (+{n - 10} more)"
        notes.append(f"note: {n} finding line(s) are set aside by the marker pq-allow and are NOT reported; a "
                     f"signed statement is not \"ready\" while one exists: "
                     f"{report._clean(', '.join(cs.suppressed[:10]))}{more}")
    return notes


def _scan_properties(pack: packs.Pack, cs: configscan.ConfigScan) -> dict[str, str]:
    """Metadata for SARIF and CBOM documents: the exact rule pack, and what was not classified. A CI
    job keeps the document and drops stderr, so the document itself must carry both."""
    props = {"asclepius:pack-id": pack.id}
    if pack.source_path:
        props["asclepius:pack-file"] = str(pack.source_path)
        props["asclepius:pack-sha256"] = "sha256:" + packs.pack_sha256(pack.source_path)
        props["asclepius:pack-bundled"] = "true" if packs.is_bundled(pack.source_path) else "false"
    if cs.unknown:
        props["asclepius:unclassified-config-algorithms"] = f"{len(cs.unknown)}: " + ", ".join(cs.names[:50])
    if cs.blocks_readiness:
        props["asclepius:settings-scan-complete"] = "false"
    if cs.suppressed:
        props["asclepius:suppressed-lines"] = f"{len(cs.suppressed)}: " + ", ".join(cs.suppressed[:20])
    return props


_own_assets_cache: dict[str, frozenset[str]] | None = None


# The ONE list of the web files that ship with the tool. The dashboard build copies them, the
# own-output check knows them by hash, and `--serve` allows them. A new file in web/ goes HERE.
WEB_RUNTIME: tuple[str, ...] = (
    "index.html", "app.js", "sample-data.js",
    # the ES modules of the page, one concern each (see web/README.md)
    "dom.js", "ui.js", "model.js", "route.js", "integrity.js", "loader.js", "shell.js", "view-overview.js",
    "view-exposure.js", "view-migration.js", "view-evidence.js", "view-certificates.js", "view-deadlines.js",
    "view-changes.js", "panel-detail.js", "dialog-integrity.js", "profile.js",
    "signer-builds.js",   # the module builds that this version accepts (generated from data/signer-builds.json)
    # the styles, the two bundled fonts and their licence (OFL 1.1)
    "tokens.css", "fonts.css", "layout.css", "components.css",
    "AtkinsonHyperlegibleNext-Variable.woff2", "AtkinsonHyperlegibleMono-Variable.woff2", "OFL.txt",
)
# The data files that a dashboard build writes beside them.
WEB_DATA: tuple[str, ...] = ("results.json", "attestation.json", "attestation.json.sig", "attestation.cbom.json",
                             "migration.json")
# The page loads its own files and nothing else: the browser blocks a request to another origin.
# The page has no inline style or script (issue #28), so neither needs 'unsafe-inline'.
WEB_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
           "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'")
_WEB_HEADERS = (("Content-Security-Policy", WEB_CSP), ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"), ("Cache-Control", "no-store"))
# Fixed content types: the MIME table of the system must not decide whether a module loads.
_WEB_TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
              ".css": "text/css; charset=utf-8", ".json": "application/json", ".woff2": "font/woff2",
              ".txt": "text/plain; charset=utf-8"}
_WEB_MAX_FILE = 64 * 1024 * 1024      # a served file larger than this is not served


def _own_assets() -> dict[str, frozenset[str]]:
    """File name -> SHA-256 values of the static files this version writes into a user tree: the
    dashboard assets and the migration scaffolds. A file is own output only when byte-identical."""
    global _own_assets_cache
    if _own_assets_cache is None:
        from asclepius import migrate as mg

        hashes: dict[str, set[str]] = {}
        web = _web_assets_dir()
        for name in WEB_RUNTIME:
            if (web / name).is_file():
                hashes.setdefault(name, set()).add(hashlib.sha256((web / name).read_bytes()).hexdigest())
        for lang, ext in mg._EXT.items():
            scaffold = mg.scaffold_for(lang)
            if scaffold is not None:
                hashes.setdefault(f"pq_hybrid_{lang}{ext}", set()).add(
                    hashlib.sha256(scaffold.encode("utf-8")).hexdigest())
        _own_assets_cache = {k: frozenset(v) for k, v in hashes.items()}
    return _own_assets_cache


def _own_reports_scope(own: list[str]) -> dict:
    return {"count": len(own), "sample": own[:10]}


_OWN_REPORTS_NOTE = ("note: {n} asclepius report file(s) in the tree were NOT scanned (the tool does not "
                     "count its own output: attestation, CBOM, scan result, SARIF, baseline, dashboard, "
                     "migration plan, its data file and scaffold files): {sample}{more}")


def _own_reports_note(own: list[str]) -> str:
    more = "" if len(own) <= 10 else f" (+{len(own) - 10} more)"
    return _OWN_REPORTS_NOTE.format(n=len(own), sample=report._clean(", ".join(own[:10])), more=more)


def _pq_scan(pack: packs.Pack, path: str, *,
             ast: bool = False) -> tuple[list, configscan.ConfigScan, list[str]]:
    """The one PQ scan: source patterns, certificates/keys, SSH/TLS settings and declared
    dependencies. Returns (findings, the settings-reader result, the tool's own report files that
    were left out of the findings).

    `pq-scan`, `attest`, `dashboard`, `tui` and `migrate` all use it, so the signed evidence and the
    report always cover the same scope."""
    if ast:
        # additive: AST owns the semantic rules on *.py; regex still covers the rest there.
        crypto = (engine.scan_crypto(pack, [path], exclude_py_rule_ids=engine.AST_RULE_IDS)
                  + engine.scan_crypto_ast(pack, [path]))
    else:
        crypto = engine.scan_crypto(pack, [path])
    certs = engine.scan_certificates([path])
    deps = engine.scan_dependency_crypto(pack, [path])
    # resolve_cert_overlaps drops a source-regex key hit when the cert parser already classified
    # that file authoritatively (with the real key size/curve), so a single key isn't double-counted.
    resolved = engine.resolve_cert_overlaps(crypto, certs)
    # The settings reader owns the directive lines it parsed: a pattern hit there would count a
    # name twice, or count a removed name (`!RC4`, `-ssh-rsa`) as a use.
    # A private key inside a JSON/YAML value goes to the key parser. It owns that line: a source
    # pattern would report the same key again, at low confidence.
    embedded = engine.scan_embedded_keys([path])
    embedded_lines = {f.location for f in embedded}
    resolved = [f for f in resolved if f.location not in embedded_lines] + embedded
    cs = configscan.scan_configs_detailed(pack, [path])
    cs.suppressed = sorted(set(cs.suppressed) | set(engine.suppressed_lines([path], pack)))
    resolved = [f for f in resolved if f.location not in cs.owned]
    # The tool does not count its own report files (they name every algorithm it found). Filtered
    # here, after the walk, so the native and the Python scan paths agree. Every skip is disclosed.
    own = ownreports.own_report_files(path, _own_assets(), ownreports.context_for(pack))
    if own:
        own_set = frozenset(own)
        resolved = [f for f in resolved
                    if f.location not in own_set and f.location.rsplit(":", 1)[0] not in own_set]
    stamped = _stamp(resolved + cs.findings + deps, pack)
    # a stable id for each finding: the key of the status file and of SARIF partialFingerprints
    stamped = [replace(f, fingerprint=fp) for f, fp in zip(stamped, status.fingerprints(stamped, path))]
    return stamped, cs, own


def _cbom_path(attestation_out: str) -> Path:
    """Default CBOM path beside an attestation: `x.json` → `x.cbom.json`, else `<name>.cbom.json`."""
    out = Path(attestation_out)
    stem = out.name[:-len(".json")] if out.name.endswith(".json") else out.name
    return out.with_name(stem + ".cbom.json")


def _sha256_tag(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def cmd_pq_scan(args: argparse.Namespace) -> int:
    pack = _load_for(args)
    root = args.path or "."
    if not _require_scan_dir(root):
        return 2
    findings, cs, own = _pq_scan(pack, root, ast=getattr(args, "ast", False))
    # pq-scan is advisory by default; --fail-on-vulnerable (or a policy file) makes it gate.
    findings, exit_code, gating = _apply_gating(findings, args, "high" if args.fail_on_vulnerable else "never")
    coverage, unreadable = _scan_coverage(root, cs, own)
    n_unreadable = coverage["unreadable_paths"]
    if n_unreadable:
        print(_unreadable_note(n_unreadable, unreadable), file=sys.stderr)
        if exit_code == 0 and gating.get("fail_on") != "never":
            exit_code = 2  # gating: can't certify "no vulnerable crypto" over paths we couldn't read
    if cs.blocks_readiness and exit_code == 0 and gating.get("fail_on") != "never":
        # the same rule for settings: an unclassified name or an unparsed line is unknown, never clean
        print("error: cannot certify the SSH/TLS settings — an unclassified algorithm name or an "
              "unparsed part of a settings file is in scope (see the notes)", file=sys.stderr)
        exit_code = 2
    try:
        scorer = risk.Scorer(_load_risk(args))
    except policy.PolicyError:
        scorer = risk.Scorer()   # _apply_gating already reported the broken policy and set exit 2
    entries, tracked = None, None
    try:
        if args.status:          # a person's decisions: shown, never a gate
            entries, sha = status.load(args.status)
            tracked = status.tracking(findings, entries, args.status, sha)
        if args.write_status:
            added = status.write(args.write_status, findings)
            print(f"wrote status file: {added} new finding(s) -> {args.write_status}", file=sys.stderr)
    except (status.StatusError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    notes = _settings_notes(cs) + ([_own_reports_note(own)] if own else [])
    props = _scan_properties(pack, cs)
    props["asclepius:risk-inputs"] = json.dumps(scorer.inputs(), sort_keys=True)
    if own:
        props["asclepius:own-reports-skipped"] = str(len(own))
    if args.format == "json":
        result = report.build_result(pack, findings, ["codebase"], coverage=coverage, gating=gating,
                                     risk=scorer, unreadable=unreadable, profile=args.profile,
                                     status_entries=entries, tracking=tracked)
        if n_unreadable or cs.blocks_readiness:
            result["clean"] = False   # part of the tree is unknown: never "clean" (see coverage)
        _add_pack_origin(result, pack)
        # `attest`, `dashboard` and `tui` never run the syntax-tree scan: a reader who compares this
        # result with an attestation must know that the two finding sets can differ for that reason
        result["ast_scan"] = bool(getattr(args, "ast", False))
        print(report.format_json(result))
    elif args.format == "sarif":
        print(report.format_sarif(pack, findings, gating, props, scorer, args.profile, entries))
    elif args.format == "cbom":
        print(report.format_cbom(findings, props, scorer))
    else:
        _print_pq_text(pack, findings, root, scorer, blocked=bool(n_unreadable) or cs.blocks_readiness,
                       profile=args.profile, status_entries=entries)
        if cs.files_read:
            print(f"note: {_SETTINGS_NOTE}")
    # the notes go to stdout with the text report, and to stderr beside a machine-readable document
    for line in notes:
        print(line, file=sys.stdout if args.format == "text" else sys.stderr)
    return exit_code


_UNREADABLE_SAMPLE = 20     # paths in `coverage.unreadable_sample`; the full list is in a scan result


def _coverage_block(path: str, cs: configscan.ConfigScan, own: list[str], unreadable: tuple[int, list[str]],
                    archives_unexamined: int) -> dict:
    """What a scan of `path` covered and did NOT cover. ONE builder: the signed attestation and every
    scan result carry this block under `coverage`, so the two statements cannot differ.

    It discloses the scan scope in the evidence: the determination excludes vendored and build
    directories and is depth-bounded, so a reader cannot over-read "quantum_ready: true"
    (CWE-1230/-345: a signed statement must not overstate coverage; crypto in node_modules is NOT
    seen). The block is always full: a key is present also when its value is zero."""
    return {
        "excluded_dirs": sorted(engine._CRYPTO_SKIP_DIRS),
        # plus any dir CONTAINING one of these (a virtualenv / CMake build tree, whatever its name)
        "excluded_dir_markers": list(engine._CRYPTO_SKIP_MARKERS),
        "max_depth": engine._CRYPTO_MAX_DEPTH,
        # only what RAN: a pack without a `config_algorithms` table reads no settings file
        "scans": _scans_run(cs),
        # asclepius report files in the tree: not scanned, and not in the content digest
        "own_reports_skipped": _own_reports_scope(own),
        # lines with a `pq-allow` comment: a finding there is not reported (the owner set it aside)
        "suppressed_lines": cs.suppressed_scope,
        "certificate_parser": _certificate_parser(),
        "settings": {"scanned": cs.ran, "files_read": cs.files_read,
                     "skipped_long_lines": cs.skipped_long_lines,
                     "unreadable_files": cs.skipped_files, "truncated": cs.truncated,
                     "templated": len(cs.templated)},
        "templated_settings": {"count": len(cs.templated), "sample": cs.templated[:10]},
        # settings names the rule pack does not know: seen, NOT classified — they block quantum_ready
        "unclassified_config_algorithms": _unclassified_scope(cs),
        "settings_note": _SETTINGS_NOTE,
        # what a "quantum_ready: true" does NOT speak for, by class
        "excluded_classes": list(_EXCLUDED_CLASSES),
        "archives_unexamined": archives_unexamined,   # archives present whose contents we don't extract
        "unreadable_paths": unreadable[0],               # could not be read: NOT scanned (blocks quantum_ready)
        "unreadable_sample": unreadable[1][:_UNREADABLE_SAMPLE],
        "note": texts.COVERAGE_NOTE,
    }


def _scan_coverage(path: str, cs: configscan.ConfigScan, own: list[str]) -> tuple[dict, list[str]]:
    """(the coverage block, the full list of unreadable paths up to the cap of a result) for a scan."""
    count, paths = engine.unreadable_paths([path], sample=report.UNREADABLE_CAP + 1)
    return _coverage_block(path, cs, own, (count, paths), engine.count_archives([path])), paths


def _add_pack_origin(result: dict, pack: packs.Pack) -> None:
    """Name the exact rule file that a result came from, and its hash. EACH command that builds a
    result calls this, so a reader can compare the hash with `pack.sha256` of the attestation.
    A pack that was built in memory has no file."""
    if pack.source_path:
        result["pack_file"] = str(pack.source_path)
        result["pack_sha256"] = "sha256:" + packs.pack_sha256(pack.source_path)


def _result_for(pack: packs.Pack, path: str, scanned: tuple[list, configscan.ConfigScan, list[str]],
                risk_cfg: risk.RiskConfig | None = None, baseline: str | None = None,
                profile: str | None = None, status_path: str | None = None) -> dict:
    """The scan result (the data of `pq-scan --format json`) from one `_pq_scan` output. With a
    `baseline` file, each finding states whether it is new, and `gating` the counts (the dashboard
    gates nothing: `fail_on` is "never")."""
    findings, cs, own = scanned
    coverage, unreadable = _scan_coverage(path, cs, own)
    entries, tracked = None, None
    if status_path is not None:      # a StatusError is a ValueError: the caller exits 2
        entries, sha = status.load(status_path)
        tracked = status.tracking(findings, entries, status_path, sha)
    gating = None
    if baseline is not None:
        new, fixed = policy.diff(findings, policy.read_baseline(baseline))
        gating = {"fail_on": "never", "suppressed": 0,
                  "baseline": {"path": baseline, "new": len(new), "unchanged": len(findings) - len(new),
                               "fixed": fixed, "_new_ids": frozenset(id(f) for f in new)}}
    result = report.build_result(pack, findings, ["codebase"], coverage=coverage, risk=risk.Scorer(risk_cfg),
                                 unreadable=unreadable, gating=gating, profile=profile,
                                 status_entries=entries, tracking=tracked)
    if coverage["unreadable_paths"] or cs.blocks_readiness:
        result["clean"] = False   # part of the tree is unknown: never "clean" (see coverage)
    _add_pack_origin(result, pack)
    result["ast_scan"] = False      # this path never runs the syntax-tree scan (see cmd_pq_scan)
    return result


STATEMENT_FORMAT = "3"      # schema_version of a signed statement: "3" names the module that signed it


def _attestation_dict(pack: packs.Pack, path: str, framework: str | None, public: str | None,
                      prescanned: tuple[list, configscan.ConfigScan, list[str]] | None = None,
                      risk_cfg: risk.RiskConfig | None = None, module: dict | None = None,
                      profile: str | None = None) -> dict:
    """Build the (unsigned) PQ-readiness attestation document for a scanned path.

    Shared by `asc attest`, `asc dashboard`, and `asc tui`. `prescanned` lets a caller pass the
    already-computed `_pq_scan` output so the tree isn't walked a second time — the
    TUI/dashboard build the findings model AND the attestation from one scan. The caller adds the
    `cbom` key (file + hash) before it signs.
    """
    findings, cs, own = prescanned if prescanned is not None else _pq_scan(pack, path)
    scorer = risk.Scorer(risk_cfg)
    vuln = sum(1 for f in findings if f.category == "quantum-vulnerable")
    weak = sum(1 for f in findings if f.category == "quantum-weakened")
    safe = sum(1 for f in findings if f.category == "quantum-safe")
    # the digest leaves out the tool's own reports and their .sig, as the findings do: two runs on
    # an unchanged tree give ONE digest
    files_scanned, content_digest, digest_truncated = engine.scope_digest(
        path, skip=ownreports.digest_skip_paths(own, ownreports.context_for(pack)))
    coverage, _unreadable = _scan_coverage(path, cs, own)
    n_unreadable = coverage["unreadable_paths"]

    attestation: dict = {
        "schema_version": STATEMENT_FORMAT,
        "tool": "asclepius",
        "version": __version__,
        "type": "pq-readiness-attestation",
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "subject": {  # binds the attestation to a specific tree state
            "path": os.path.abspath(path),
            "files_scanned": files_scanned,
            "content_digest": f"sha256:{content_digest}",
            "digest_truncated": digest_truncated,   # True if the tree exceeded the hashing cap
        },
        # the hash names the exact rule file the result came from (a pack built in memory has none)
        "pack": {"id": pack.id, "published": pack.published,
                 "sha256": ("sha256:" + packs.pack_sha256(pack.source_path)) if pack.source_path else None},
        # unreadable paths are uncertain, never clean: they block a readiness claim (fail closed)
        # ... and so does an unclassified settings name or an unparsed part of a settings file
        # ... and so does a finding that a pq-allow marker sets aside (maintainer decision): the daily
        # scan honours the marker, the signed statement does not call the tree ready over it
        "quantum_ready": vuln == 0 and n_unreadable == 0 and not cs.blocks_readiness and not cs.suppressed,
        # what the scan covered and did not cover: one builder for the signed and the unsigned copy
        "coverage": coverage,
        "readiness_criterion": texts.READINESS_CRITERION,
        "summary": {"quantum_vulnerable": vuln, "quantum_weakened": weak, "quantum_safe": safe},
        # exposure score per finding (risk.py): it ranks the findings. It is NOT part of the
        # quantum_ready rule, and `risk_inputs` states every input, the formula and its source.
        "findings": [
            {"category": f.category, "detail": f.detail, "location": f.location,
             "exposure": scorer.exposure(f).as_dict(),
             **profiles.finding_fields(profile, f)}
            for f in findings
        ],
        "risk_inputs": scorer.inputs(),
    }
    if profile is not None:      # report only: quantum_ready above does not read it
        attestation["profile"] = profiles.block(profile, findings)
    if framework:
        attestation["framework"] = framework
        _check_framework(framework)   # fail closed: signed evidence never carries a label that maps nothing
        # an inventory is EVIDENCE for these controls; it is not an assessment of them
        attestation["controls"] = [c.as_dict() for c in frameworks.controls_for(framework) or ()]
        attestation["controls_note"] = frameworks.controls_note(framework)
        sections = frameworks.migration_sections(framework)
        if sections:
            attestation["plan_sections"] = list(sections)
    # A statement that gets a signature always has the signer block: the algorithm and the module, as
    # the signer program stated them (`module`). The key id only when the caller gave the public key.
    # With no module the document is a view for a screen: it gets no signature and no signer block.
    signer: dict = {"algorithm": signing.ALGORITHM}
    if module is not None:
        signer["module"] = module
    if public:
        try:
            kid = hashlib.sha256(Path(public).read_bytes()).hexdigest()[:16]
        except OSError as e:  # fail closed: the operator asked for a signer id — don't silently drop it
            raise signing.SignatureError(f"cannot read --public key {public}: {e.strerror or e}") from e
        signer["key_id"] = f"sha256:{kid}"
    if module is not None or public:
        attestation["signer"] = signer
    return attestation


def _signed_evidence(pack: packs.Pack, path: str, framework: str | None, public: str | None,
                     secret: str, cbom_name: str,
                     prescanned: tuple[list, configscan.ConfigScan, list[str]] | None = None,
                     risk_cfg: risk.RiskConfig | None = None,
                     profile: str | None = None) -> tuple[dict, bytes, bytes, bytes]:
    """Scan once and return (attestation, attestation bytes, signature, CBOM bytes).

    The CBOM is built first and its hash goes into the envelope, so the one signature seals the
    inventory too. Nothing is written here: the caller writes all files or none."""
    # Ask the signer program what it is BEFORE the scan: no program, or one that this version does not
    # accept, stops here. Its answer goes into the statement, inside the bytes that it signs.
    info = signing.signer_info()
    scanned = prescanned if prescanned is not None else _pq_scan(pack, path)
    findings, cs, _own = scanned
    scorer = risk.Scorer(risk_cfg)
    props = _scan_properties(pack, cs)
    props["asclepius:risk-inputs"] = json.dumps(scorer.inputs(), sort_keys=True)
    cbom = report.format_cbom(findings, props, scorer).encode("utf-8")
    attestation = _attestation_dict(pack, path, framework, public, prescanned=scanned, risk_cfg=risk_cfg,
                                    module=signing.module_block(info), profile=profile)
    attestation["cbom"] = {"file": cbom_name, "sha256": _sha256_tag(cbom)}
    blob = json.dumps(attestation, indent=2, sort_keys=True).encode("utf-8")
    sig, signed_by = signing.sign(Path(secret), blob)
    if signed_by != info:
        raise signing.SignatureError("the program that signed is not the program that the statement names")
    if public and not signing.verify(Path(public), blob, sig):
        # the signer key_id in the evidence comes from --public: it must be the key that verifies it
        raise signing.SignatureError(f"--public {public} does not match --secret (the signature does "
                                     "not verify under it)")
    return attestation, blob, sig, cbom


def cmd_attest(args: argparse.Namespace) -> int:
    """Run a PQ-readiness scan and emit an ML-DSA-signed attestation (compliance evidence)."""
    risk_cfg = _load_risk(args)
    _check_framework(args.framework)
    pack = _load_for(args)
    if not _require_scan_dir(args.path):
        return 2
    out = Path(args.output or "attestation.json")
    sig_out = Path(str(out) + ".sig")
    cbom_out = Path(args.cbom_output) if args.cbom_output else _cbom_path(str(out))
    # Check every output path BEFORE the scan: a bad path must write nothing (no partial evidence).
    targets = [t.resolve() for t in (out, sig_out, cbom_out)]
    if len(set(targets)) != len(targets):
        print("error: the attestation, its .sig and the CBOM need three different output paths",
              file=sys.stderr)
        return 2
    for t in targets:
        if not t.parent.is_dir():
            print(f"error: output directory does not exist: {t.parent}", file=sys.stderr)
            return 2
        if t.is_dir():
            print(f"error: output path is a directory: {t}", file=sys.stderr)
            return 2
    try:
        attestation, blob, sig, cbom = _signed_evidence(
            pack, args.path, args.framework, args.public, args.secret, cbom_out.name, risk_cfg=risk_cfg,
            profile=args.profile)
        _write_all([(cbom_out, cbom), (out, blob), (sig_out, sig)])
    except signing.SignatureError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    s = attestation["summary"]
    print(f"wrote {out} (+ {sig_out.name}, {cbom_out.name}) — quantum_ready={attestation['quantum_ready']}, "
          f"{s['quantum_vulnerable']} vulnerable / {s['quantum_weakened']} weakened / "
          f"{s['quantum_safe']} safe, signed with {signing.ALGORITHM}", file=sys.stderr)
    print(f"signer: {_stated_module(attestation['signer']['module'])}", file=sys.stderr)
    return 0


def _plan_inventory(pack: packs.Pack, cs: configscan.ConfigScan, findings: list) -> dict:
    """What a migration plan states about the scan behind it (OMB M-26-15: the methods and tools)."""
    return {
        "pack_id": pack.id,
        "pack_sha256": ("sha256:" + packs.pack_sha256(pack.source_path)) if pack.source_path else "no file",
        "scans": _scans_run(cs), "excluded_classes": list(_EXCLUDED_CLASSES),
        "vulnerable": sum(1 for f in findings if f.category == "quantum-vulnerable"),
        "weakened": sum(1 for f in findings if f.category == "quantum-weakened"),
        "safe": sum(1 for f in findings if f.category == "quantum-safe"),
    }


def _scan_result_json(pack: packs.Pack, path: str, risk_cfg: risk.RiskConfig | None = None) -> dict:
    """The data `asc pq-scan --format json` produces (findings + indicators), for the dashboard."""
    return _result_for(pack, path, _pq_scan(pack, path), risk_cfg)


def _web_assets_dir() -> Path:
    """The bundled static dashboard, shipped inside the package (web/ next to this module).

    From the air-gapped `.pyz` that path is inside the zip, so the assets are extracted to a private
    temp dir first. On failure the in-package path is returned and the caller reports it missing."""
    web = Path(__file__).resolve().parent / "web"
    if web.is_dir():
        return web
    from . import _bootstrap

    try:
        return _bootstrap.extract_web_assets()
    except (RuntimeError, OSError):
        return web


def _build_web_pack(out_dir: Path, *, scan_path: str | None, pack: packs.Pack | None,
                    secret: str | None, public: str | None, framework: str | None,
                    risk_cfg: risk.RiskConfig | None = None, baseline: str | None = None,
                    profile: str | None = None, status_path: str | None = None) -> dict:
    """Assemble the static dashboard into out_dir and (optionally) inject a real scan:
    results.json plus, when a signing key is given, a signed attestation.json. Returns a manifest.
    """
    import shutil

    web = _web_assets_dir()
    if not (web / "index.html").is_file():
        raise packs.PackError(f"dashboard assets not found at {web} (reinstall asclepius)")
    runtime = WEB_RUNTIME
    manifest: dict = {"assets": [n for n in runtime if (web / n).is_file()], "scanned": None, "signed": False}
    # Scan and sign BEFORE the first file is written: a signature that fails must leave no directory
    # that looks like a build (an unsigned page in the place of the signed one that the user asked for).
    data: list[tuple[str, str]] = []
    evidence: list[tuple[Path, bytes]] = []
    if scan_path is not None and pack is not None:
        scanned = _pq_scan(pack, scan_path)   # ONE scan feeds results.json and the attestation
        result = _result_for(pack, scan_path, scanned, risk_cfg, baseline, profile, status_path)
        data.append(("results.json", json.dumps(result, indent=2)))
        manifest["scanned"] = scan_path
        manifest["findings"] = len(result.get("findings", []))
        # the migration plan as data, from the same scan: the page shows the plan, not only the findings
        from asclepius import migrate as mg

        plan = mg.plan_data(scan_path, __version__, scanned[0], risk.Scorer(risk_cfg), framework,
                            _plan_inventory(pack, scanned[1], scanned[0]), profile)
        data.append(("migration.json", mg.format_json(plan)))
        manifest["migration"] = True
        if secret:
            _att, blob, sig, cbom = _signed_evidence(pack, scan_path, framework, public, secret,
                                                     "attestation.cbom.json", prescanned=scanned,
                                                     risk_cfg=risk_cfg, profile=profile)
            evidence = [(out_dir / "attestation.cbom.json", cbom), (out_dir / "attestation.json", blob),
                        (out_dir / "attestation.json.sig", sig)]
            manifest["signed"] = True
    out_dir.mkdir(parents=True, exist_ok=True)
    for name in runtime:
        src = web / name
        if src.is_file():
            shutil.copy2(src, out_dir / name)
    for name, text in data:
        (out_dir / name).write_text(text, encoding="utf-8")
    if evidence:
        _write_all(evidence)
    return manifest


def _web_handler(directory: Path, host: str, allowed: frozenset[str]) -> type:
    """The request handler of the dashboard: `asc dashboard` and `asc dashboard --serve` use it.

    It serves ONLY the names in `allowed`, from ONE directory: regular files, no symbolic link, no
    sub-directory, no listing, GET and HEAD. Each answer has the security headers. It answers only
    a request that is addressed to the name it is bound to."""
    import http.server
    import stat

    # DNS-rebinding guard (CWE-350): a hostile web page can point its own hostname at 127.0.0.1 and
    # have the victim's browser fetch results.json from us. The browser still sends THAT hostname in
    # the Host header, so only answer requests addressed to the name we bound (or a loopback alias).
    allowed_hosts = {host.lower(), f"[{host.lower()}]", "127.0.0.1", "localhost", "[::1]"}

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "asclepius"
        sys_version = ""

        def end_headers(self) -> None:
            for name, value in _WEB_HEADERS:
                self.send_header(name, value)
            super().end_headers()

        def _host_ok(self) -> bool:
            name = (self.headers.get("Host") or "").strip().lower()
            if name.startswith("["):  # [::1]:port
                name = name.split("]", 1)[0] + "]"
            else:
                name = name.rsplit(":", 1)[0]
            return name in allowed_hosts

        def _read(self) -> bytes | None:
            """The bytes of the named file, or None: not in the list, not a regular file, too large."""
            name = self._name()
            if name not in allowed:        # a name with a separator or `..` is never in the list
                return None
            try:
                fd = os.open(directory / name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            except OSError:
                return None                # absent, or a symbolic link
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_size > _WEB_MAX_FILE:
                    return None            # a directory, a device, or over the size cap
                with os.fdopen(os.dup(fd), "rb") as fh:
                    return fh.read(_WEB_MAX_FILE)
            finally:
                os.close(fd)

        def _name(self) -> str:
            """The file name of the request: the path with no query, and with no leading slash. No
            decoding: an encoded or doubled separator gives a name that is not in the list."""
            path = self.path.split("?", 1)[0].split("#", 1)[0]
            return (path[1:] or "index.html") if path.startswith("/") else ""

        def _answer(self, with_body: bool) -> None:
            if not self._host_ok():
                self.send_error(421, "Misdirected Request")  # not addressed to this loopback server
                return
            body = self._read()
            if body is None:
                self.send_error(404, "Not Found")
                return
            suffix = os.path.splitext(self._name())[1]
            self.send_response(200)
            self.send_header("Content-Type", _WEB_TYPES.get(suffix, "application/octet-stream"))
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if with_body:
                self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802 — http.server's naming
            self._answer(True)

        def do_HEAD(self) -> None:  # noqa: N802
            self._answer(False)

        def log_message(self, format, *args):  # noqa: A002 — keep the terminal quiet
            return

    return Handler


def _built_version(directory: Path) -> str:
    """The version that wrote results.json of a build, as text for a refusal line, or ''."""
    try:
        data = json.loads((directory / "results.json").read_text(encoding="utf-8"))
        version = data["version"]
    except (OSError, ValueError, KeyError, TypeError):
        return ""
    ok = isinstance(version, str) and re.fullmatch(r"[0-9A-Za-z.+\-]{1,32}", version) is not None
    return f" (the build is of version {version})" if ok else ""


def _serve_refusal(directory: Path) -> str | None:
    """Why `--serve` does not serve `directory`, or None. It serves a directory that
    `asc dashboard --build` of THIS version wrote: each web file in it must equal the bundled file,
    or the page would run code that the tool did not ship. Each web file and each data file that is
    present must be a regular file, not a symbolic link."""
    if not directory.is_dir():
        return f"{directory} is not a directory"
    if not os.path.lexists(directory / "index.html"):
        return f"{directory} has no index.html: it is not a build of `asc dashboard --build`"
    bundled = _own_assets()
    for name in WEB_RUNTIME + WEB_DATA:
        path = directory / name
        if not os.path.lexists(path):
            continue
        # the handler does not serve such a file: say so at start, not with a page that lacks data
        if path.is_symlink() or not path.is_file():
            return f"{path} is a symbolic link or not a regular file"
        if name in WEB_DATA:
            continue                   # data of a scan: untrusted input to the page, no fixed bytes
        if hashlib.sha256(path.read_bytes()).hexdigest() not in bundled.get(name, frozenset()):
            return (f"{name} is not the file of this asclepius {__version__}{_built_version(directory)}: a "
                    "build of another version, or a changed file, cannot be served. Build it again with "
                    "`asc dashboard --build`")
    return None


def _serve_directory(directory: Path, args: argparse.Namespace, what: str) -> int:
    """Serve `directory` with the dashboard handler until Ctrl-C. Exit 2 when the port cannot bind."""
    import contextlib
    import http.server
    import threading
    import webbrowser

    host = args.host

    class Server(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6 if ":" in host else socket.AF_INET  # --host ::1 works

        def server_bind(self) -> None:
            # NOT HTTPServer.server_bind: it calls socket.getfqdn(), a reverse-DNS lookup — network
            # egress from an "offline" tool, and on an air-gapped host it can hang startup (and
            # block signal handling) for as long as the resolver times out.
            socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = str(self.server_address[0]), int(self.server_address[1])

    try:
        httpd = Server((host, args.port), _web_handler(directory, host, frozenset(WEB_RUNTIME + WEB_DATA)))
    except OSError as e:
        print(f"error: cannot bind {host}:{args.port} — {e}", file=sys.stderr)
        return 2
    port = httpd.server_address[1]
    url = f"http://[{host}]:{port}/" if ":" in host else f"http://{host}:{port}/"
    print(f"asclepius dashboard — serving {what} at {url}", file=sys.stderr)
    print("  loopback only · no egress · Ctrl-C to stop", file=sys.stderr)
    if not args.no_open:
        with contextlib.suppress(Exception):
            threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping dashboard", file=sys.stderr)
    finally:
        httpd.server_close()
    return 0


def _loopback_refusal(args: argparse.Namespace) -> bool:
    """True, with a message, when the host is not loopback and --insecure is absent: the dashboard
    discloses the crypto inventory."""
    if args.host not in ("127.0.0.1", "localhost", "::1") and not args.insecure:
        print(f"refusing to bind non-loopback host {args.host!r} without --insecure", file=sys.stderr)
        return True
    return False


def cmd_dashboard(args: argparse.Namespace) -> int:
    """Build the static PQ-readiness dashboard and serve it on loopback (opens a browser)."""
    import shutil

    # Serve an existing build: no rule pack, no scan, no file written.
    if args.serve:
        if args.build:
            print("error: use --build and --serve in two commands: build first, then serve", file=sys.stderr)
            return 2
        if _loopback_refusal(args):
            return 2
        directory = Path(args.serve)
        reason = _serve_refusal(directory)
        if reason:
            print(f"error: {reason}", file=sys.stderr)
            return 2
        return _serve_directory(directory, args, f"the build in {directory}")

    risk_cfg = _load_risk(args)
    _check_framework(args.framework)
    pack = None if args.no_scan else _load_for(args)
    scan_path = None if args.no_scan else (args.path or ".")
    if scan_path is not None and not _require_scan_dir(scan_path):
        return 2
    if args.baseline and scan_path is None:
        print("error: --baseline needs a scan: it compares this scan with the baseline", file=sys.stderr)
        return 2
    if args.baseline and not Path(args.baseline).is_file():
        print(f"error: baseline file not found: {args.baseline}", file=sys.stderr)
        return 2

    # Build mode: write the static web pack to a directory and exit (deployment / air-gap copy).
    if args.build:
        out = Path(args.build)
        try:
            man = _build_web_pack(out, scan_path=scan_path, pack=pack, secret=args.secret,
                                  public=args.public, framework=args.framework, risk_cfg=risk_cfg,
                                  baseline=args.baseline, profile=args.profile, status_path=args.status)
        except (packs.PackError, signing.SignatureError, OSError, ValueError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        extra = ""
        if man["scanned"]:
            extra += f", results.json [{man.get('findings', 0)} findings], migration.json"
        if man["signed"]:
            extra += ", attestation.json (+ .sig)"
        print(f"built dashboard -> {out}/  ({', '.join(man['assets'])}{extra})", file=sys.stderr)
        print(f"open it with: asc dashboard --serve {out}", file=sys.stderr)
        return 0

    # Serve mode: loopback-only by default (the dashboard discloses your crypto inventory).
    if _loopback_refusal(args):
        return 2
    serve_dir = Path(tempfile.mkdtemp(prefix="asclepius-dashboard-"))
    try:
        man = _build_web_pack(serve_dir, scan_path=scan_path, pack=pack, secret=args.secret,
                              public=args.public, framework=args.framework, risk_cfg=risk_cfg,
                              baseline=args.baseline, profile=args.profile, status_path=args.status)
        what = f"real scan of {scan_path}" + (" (signed)" if man["signed"] else "") if scan_path else "sample scan"
        return _serve_directory(serve_dir, args, what)
    except (packs.PackError, signing.SignatureError, OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    finally:
        shutil.rmtree(serve_dir, ignore_errors=True)


# A directory is a "repo" if it carries one of these root markers; a directory that is NOT a repo but
# CONTAINS several is an "estate" (e.g. ~/dev with many checkouts) — scan each child and roll up.
_REPO_MARKERS = (".git", "package.json", "Cargo.toml", "pyproject.toml", "go.mod", "pom.xml",
                 "build.gradle", "Gemfile", "composer.json", "requirements.txt", "setup.py")


def _looks_like_repo(path: str) -> bool:
    p = Path(path)
    return any((p / m).exists() for m in _REPO_MARKERS)


def _discover_repos(parent: str) -> list[str]:
    """Immediate child directories of `parent` that look like repos (sorted, dotfiles skipped)."""
    out: list[str] = []
    try:
        for child in sorted(Path(parent).iterdir(), key=lambda c: c.name.lower()):
            if child.is_dir() and not child.name.startswith(".") and _looks_like_repo(str(child)):
                out.append(str(child))
    except OSError:
        pass
    return out


def _is_estate_target(path: str) -> bool:
    """True when `path` is a parent-of-repos (not itself a repo, but has >=2 child repos)."""
    return not _looks_like_repo(path) and len(_discover_repos(path)) >= 2


def _scan_estate(pack: packs.Pack, parent: str, progress=None) -> list[tuple]:
    """Scan each child repo of `parent`; returns [(name, path, findings or None), …] — None means
    the scan of that repo failed. Reports per-repo
    progress via `progress(done, total, name)` so the TUI loader can show which repo is scanning."""
    repos = _discover_repos(parent)
    total = len(repos)
    results: list[tuple] = []
    for i, repo in enumerate(repos):
        if progress:
            progress(i, total, os.path.basename(repo))
        try:
            findings = _scan_result_json(pack, repo)["findings"]
        except Exception:
            findings = None   # a FAILED scan is unknown, never clean: the scorecard marks it
        results.append((os.path.basename(repo), repo, findings))
    if progress:
        progress(total, total, "")
    return results


def cmd_tui(args: argparse.Namespace) -> int:
    """Interactive terminal dashboard — the TUI twin of `asc dashboard` (air-gapped / SSH)."""
    if not sys.stdout.isatty() or not sys.stdin.isatty():
        print("asc tui needs an interactive terminal (a TTY). For non-interactive use try "
              "`asc pq-scan` or `asc dashboard --build`.", file=sys.stderr)
        return 2
    try:
        import curses  # noqa: F401  — Unix stdlib; absent on bare Windows
    except ImportError:
        print("the TUI needs a Unix terminal (curses is unavailable here). "
              "On Windows use `asc dashboard` (web) or the plain `asc pq-scan` CLI.", file=sys.stderr)
        return 2

    from asclepius import tui

    risk_cfg = _load_risk(args)
    _check_framework(args.framework)
    pack = _load_for(args)
    if not _require_scan_dir(args.path):
        return 2
    estate = _is_estate_target(args.path)  # a parent-of-repos -> per-repo scorecard

    def rescan_one(path: str):
        # Scan a tree ONCE and build both the findings model and attestation from it.
        scanned = _pq_scan(pack, path)
        result = _result_for(pack, path, scanned, risk_cfg)
        attestation = _attestation_dict(pack, path, args.framework, args.public, prescanned=scanned,
                                        risk_cfg=risk_cfg)
        return tui.build_model(result["findings"], attestation)

    def rescan() -> dict:
        if estate:
            return tui.build_estate_model(_scan_estate(pack, args.path))
        return rescan_one(args.path)

    try:
        return tui.run(rescan, subject=os.path.abspath(args.path))
    except KeyboardInterrupt:
        return 130
    except Exception as e:  # never leave the terminal wedged on an unexpected curses error
        print(f"tui error: {e}", file=sys.stderr)
        return 2


def cmd_migrate(args: argparse.Namespace) -> int:
    """Scan, then emit a reviewable migration plan + scaffolding (never edits your source)."""
    from asclepius import migrate as mg

    scorer = risk.Scorer(_load_risk(args))
    path = args.path or "."
    if not _require_scan_dir(path):
        return 2
    if args.framework and not frameworks.migration_sections(args.framework):
        print(f"error: no plan format for framework '{args.framework}' "
              "(a plan format exists for: omb-m-26-15)", file=sys.stderr)
        return 2
    outdir = Path(args.output or "asclepius-migration")
    if outdir.exists() and not outdir.is_dir():
        print(f"error: output path exists and is not a directory: {outdir}", file=sys.stderr)
        return 2
    if outdir.is_dir() and any(outdir.iterdir()) and not args.force:
        print(f"refusing to write into non-empty {outdir} (use --force to overwrite)", file=sys.stderr)
        return 2
    pack = _load_for(args)
    findings, cs, own = _pq_scan(pack, path)
    # the plan covers classified findings only: say what it lacks
    for line in _settings_notes(cs) + ([_own_reports_note(own)] if own else []):
        print(line, file=sys.stderr)
    try:
        inventory = _plan_inventory(pack, cs, findings)
        man = mg.write_migration(outdir, path, findings, __version__, scorer, args.framework, inventory,
                                 args.profile)
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    langs = ", ".join(man["languages"]) or "—"
    print(f"wrote migration plan -> {outdir}/ ({man['actionable']} actionable finding(s) in "
          f"{man['families']} family(ies); languages: {langs})", file=sys.stderr)
    for fn in man["files"]:
        print(f"  {outdir}/{fn}", file=sys.stderr)
    if man["mentions"]:
        print(f"note: {man['mentions']} non-actionable mention(s) (doc/test/config) listed but not "
              "in the migration order", file=sys.stderr)
    print(f"review the plan, then track with: asclepius pq-scan {path} --baseline asclepius-baseline.json",
          file=sys.stderr)
    return 0


def cmd_rollup(args: argparse.Namespace) -> int:
    data = rollup.aggregate(args.paths)
    for skipped in data["sources"]["skipped"]:
        print(f"skipped {skipped['file']}: supply-chain result from pack '{skipped['pack']}' "
              "(not supported since 0.2.0)", file=sys.stderr)
    if data["sources"]["count"] == 0:
        # nothing readable is a setup error, not a clean estate — exit non-zero
        print("rollup: no readable scan-result JSON found in the given paths", file=sys.stderr)
        return 2
    out = report.format_json(data) if args.format == "json" else rollup.format_text(data)
    if args.output:
        Path(args.output).write_text(out + "\n", encoding="utf-8")
        print(f"wrote rollup -> {args.output}", file=sys.stderr)
    else:
        print(out)
    if data["totals"].get("truncated"):
        print("rollup: WARNING — coverage was capped (truncated); totals are a lower bound", file=sys.stderr)
    # Fleet gate (fail-closed): non-zero if the AGGREGATED findings include any failing indicator
    # (critical/high AND not low-confidence — derived from the findings themselves, not a
    # self-reported scalar), OR if any source was unreadable (an unreadable host is uncertain, never
    # assumed clean). Low-confidence findings are advisory and don't trip the fleet, matching the
    # single-scan gate (policy.failing).
    has_indicators = data["totals"].get("failing_indicators", 0) > 0
    return 1 if (has_indicators or data["sources"]["unreadable"]) else 0


def cmd_list_packs(_args: argparse.Namespace) -> int:
    found = packs.list_builtin_packs()
    if not found:
        # No indicators available is a setup/environment failure, NOT a clean
        # result — exit non-zero so CI can't mistake "couldn't load packs" for
        # "scanned and found nothing".
        print("no builtin packs found (set ASCLEPIUS_PACKS_DIR or pass a path)", file=sys.stderr)
        return 2
    for f in found:
        try:
            p = packs.load_pack(f)
            print(f"{p.id:20}  {p.name}")
        except packs.PackError:
            print(f"{f.stem:20}  (invalid)")
    return 0


def _add_signature_flags(sp: argparse.ArgumentParser) -> None:
    sp.add_argument("--require-signature", action="store_true",
                    help="refuse the pack unless its ML-DSA signature (<pack>.sig) verifies (exit 2)")
    sp.add_argument("--key", metavar="FILE", help="trust public key (or $ASCLEPIUS_TRUST_KEY)")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="asc",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "asclepius — offline, sovereign cryptographic assurance.\n\n"
            "Inventory your quantum-vulnerable crypto and prove post-quantum readiness\n"
            "with ML-DSA-signed, scope-disclosing evidence.\n\n"
            "Read-only - no network - no telemetry."
        ),
        epilog=(
            "examples:\n"
            "  asc pq-scan . --format cbom              inventory quantum-vulnerable crypto (CBOM)\n"
            "  asc attest . --secret k.sec --framework nist-800-53   signed PQ-readiness evidence\n"
            "  asc dashboard .                          open the offline web dashboard (browser)\n"
            "  asc tui .                                the same, in your terminal (air-gapped / SSH)\n\n"
            "Attestations are signed with ML-DSA-65 (NIST FIPS 204). The bundled rule pack is not signed:\n"
            "use --require-signature for a custom pack. Everything is local."
        ),
    )
    p.add_argument("--version", action="version", version=f"asclepius {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("validate", help="validate a pack against the schema")
    v.add_argument("pack", help="path to a .yaml pack")
    v.set_defaults(func=cmd_validate, needs_packs=True)

    lp = sub.add_parser("list-packs", help="list bundled + installed packs")
    lp.set_defaults(func=cmd_list_packs, needs_packs=True)

    ro = sub.add_parser("rollup", help="aggregate many pq-scan JSON results into an estate report")
    ro.add_argument("paths", nargs="+", help="result JSON files and/or directories of *.json")
    ro.add_argument("--format", choices=("text", "json"), default="text")
    ro.add_argument("-o", "--output", help="write the rollup to a file instead of stdout")
    ro.set_defaults(func=cmd_rollup)

    kg = sub.add_parser("keygen", help="generate an ML-DSA-65 signing keypair (maintainers)")
    kg.add_argument("--secret-out", dest="secret_out", required=True, help="secret key output path")
    kg.add_argument("--public-out", dest="public_out", required=True, help="public key output path")
    kg.set_defaults(func=cmd_keygen)

    sg = sub.add_parser("sign", help="sign a file (a custom pack) with an ML-DSA-65 secret key")
    sg.add_argument("pack", help="file to sign (a pack .yaml)")
    sg.add_argument("--secret", required=True, help="path to the ML-DSA secret key")
    sg.add_argument("-o", "--output", help="signature output (default: <pack>.sig)")
    sg.set_defaults(func=cmd_sign)

    vf = sub.add_parser("verify", help="verify the ML-DSA signature of an attestation or a pack")
    vf.add_argument("pack", help="pack file or bundled pack id (e.g. pq-readiness)")
    vf.add_argument("--key", help="trust public key (or $ASCLEPIUS_TRUST_KEY)")
    vf.add_argument("--sig", help="signature file (default: <pack>.sig)")
    vf.add_argument("--cbom", metavar="FILE",
                    help="also check that FILE is the CBOM a signed attestation seals (by its hash)")
    vf.set_defaults(func=cmd_verify, needs_packs=True)

    pq = sub.add_parser("pq-scan", help="scan source for quantum-vulnerable crypto (PQ readiness)")
    pq.add_argument("path", nargs="?", default=".", help="directory to scan (default: .)")
    pq.add_argument("--pack", default="pq-readiness", help="crypto-rules pack (default: pq-readiness)")
    _add_signature_flags(pq)
    pq.add_argument("--format", choices=("text", "json", "sarif", "cbom"), default="text")
    pq.add_argument("--ast", action="store_true",
                    help="semantic AST scan for Python files: alias-aware, ignores comments/strings "
                         "(higher precision; *.py only, other languages still use regex)")
    pq.add_argument("--fail-on-vulnerable", action="store_true",
                    help="exit 1 if Shor-breakable crypto is found (for CI gating)")
    pq.add_argument("--policy", help="policy file (ignore-list + fail threshold); else auto-discovered")
    pq_base = pq.add_mutually_exclusive_group()
    pq_base.add_argument("--baseline", help="fail only on findings NOT in this baseline (track migration)")
    pq_base.add_argument("--write-baseline", help="write the current findings as a baseline file")
    _add_profile_flag(pq)
    pq_status = pq.add_mutually_exclusive_group()
    pq_status.add_argument("--status", metavar="FILE",
                           help="status file: show the state, owner and note of each finding it names (never a gate)")
    pq_status.add_argument("--write-status", metavar="FILE",
                           help="add each new finding to this status file as `open` (existing entries stay)")
    pq.set_defaults(func=cmd_pq_scan, needs_packs=True)

    at = sub.add_parser("attest", help="emit an ML-DSA-signed PQ-readiness attestation (evidence)")
    at.add_argument("path", nargs="?", default=".", help="directory to scan (default: .)")
    at.add_argument("--secret", required=True, help="ML-DSA secret key to sign the attestation")
    at.add_argument("--public", help="public key to embed a signer key_id (for non-repudiation)")
    at.add_argument("--pack", default="pq-readiness", help="crypto-rules pack")
    _add_signature_flags(at)
    at.add_argument("--policy", help="policy file: its `risk:` block sets the exposure-score inputs; "
                    "else auto-discovered")
    fw_known = ", ".join(sorted(frameworks.CONTROLS))
    at.add_argument("--framework", help=f"list the controls that the inventory is evidence for: {fw_known}")
    at.add_argument("-o", "--output", help="attestation output (default: attestation.json)")
    at.add_argument("--cbom-output", metavar="FILE",
                    help="CBOM output (default: beside the attestation, <name>.cbom.json)")
    _add_profile_flag(at)
    at.set_defaults(func=cmd_attest, needs_packs=True)

    mig = sub.add_parser("migrate",
                         help="emit a reviewable migration plan + scaffolding (guided remediation)")
    mig.add_argument("path", nargs="?", default=".", help="directory to scan (default: .)")
    mig.add_argument("--pack", default="pq-readiness", help="crypto-rules pack")
    _add_signature_flags(mig)
    mig.add_argument("--policy", help="policy file: its `risk:` block sets the exposure-score inputs; "
                     "else auto-discovered")
    mig.add_argument("-o", "--output", help="output directory (default: asclepius-migration)")
    mig.add_argument("--force", action="store_true", help="overwrite a non-empty output directory")
    mig.add_argument("--framework", help="write the plan in the section order of a framework: omb-m-26-15")
    _add_profile_flag(mig)
    mig.set_defaults(func=cmd_migrate, needs_packs=True)

    db = sub.add_parser("dashboard",
                        help="build & serve the offline PQ-readiness web dashboard (opens a browser)")
    db.add_argument("path", nargs="?", default=".", help="directory to scan and visualise (default: .)")
    db.add_argument("--pack", default="pq-readiness", help="crypto-rules pack")
    _add_signature_flags(db)
    db.add_argument("--policy", help="policy file: its `risk:` block sets the exposure-score inputs; "
                    "else auto-discovered")
    db.add_argument("--no-scan", action="store_true",
                    help="don't scan; serve the bundled sample dataset (a real captured scan)")
    db.add_argument("--secret",
                    help="ML-DSA secret key — also sign an attestation so the Evidence view is signed")
    db.add_argument("--public", help="public key to embed a signer key_id in the attestation")
    db.add_argument("--framework", help=f"controls for the attestation: {fw_known}")
    _add_profile_flag(db)
    db.add_argument("--status", metavar="FILE", help="status file: the page shows the state of each finding it names")
    db.add_argument("--baseline", help="baseline file of `pq-scan --write-baseline`: the Changes view shows "
                                       "the new, unchanged and fixed findings")
    db.add_argument("--serve", metavar="DIR",
                    help="serve a directory that `--build` wrote: no scan, no file written, loopback only")
    db.add_argument("--build", metavar="DIR",
                    help="build the static web pack into DIR and exit (don't serve)")
    db.add_argument("--port", type=int, default=8787, help="port (default 8787; 0 = OS-assigned)")
    db.add_argument("--host", default="127.0.0.1", help="bind host (default 127.0.0.1)")
    db.add_argument("--no-open", action="store_true", help="don't open the browser automatically")
    db.add_argument("--insecure", action="store_true",
                    help="allow binding a non-loopback host (DANGER: exposes your crypto inventory)")
    db.set_defaults(func=cmd_dashboard, needs_packs=True)

    tu = sub.add_parser("tui",
                        help="interactive terminal dashboard (the TUI twin of `dashboard`, for SSH/air-gap)")
    tu.add_argument("path", nargs="?", default=".", help="directory to scan and visualise (default: .)")
    tu.add_argument("--pack", default="pq-readiness", help="crypto-rules pack")
    _add_signature_flags(tu)
    tu.add_argument("--policy", help="policy file: its `risk:` block sets the exposure-score inputs; "
                    "else auto-discovered")
    tu.add_argument("--public", help="public key to show a signer key_id in the Evidence view")
    tu.add_argument("--framework", help=f"controls for the Evidence view: {fw_known}")
    tu.set_defaults(func=cmd_tui, needs_packs=True)
    return p


def _exit_cleanly_on_sigterm() -> None:
    """Turn SIGTERM (`kill`, a container stop, a CI timeout) into SystemExit so `finally` blocks and
    atexit handlers run — the dashboard's staged results.json and the .pyz's extracted data live in
    private temp dirs that were otherwise left behind. Main thread only, and only if nobody else
    installed a handler."""
    import signal
    import threading

    if threading.current_thread() is not threading.main_thread():
        return
    if signal.getsignal(signal.SIGTERM) is signal.SIG_DFL:
        signal.signal(signal.SIGTERM, lambda signum, _frame: sys.exit(128 + signum))


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _exit_cleanly_on_sigterm()
    # Materialise bundled packs only for commands that resolve them — and only
    # after parse_args, so --version/--help (which exit during parsing) never
    # trigger extraction. A no-op outside the air-gapped .pyz binary.
    if getattr(args, "needs_packs", False):
        from asclepius._bootstrap import ensure_bundled_data

        try:
            ensure_bundled_data()
        except RuntimeError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
    try:
        return args.func(args)
    except packs.PackError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except policy.PolicyError as e:   # a broken policy fails closed, loudly
        print(str(e), file=sys.stderr)
        return 2
    except OSError as e:
        # e.g. an unwritable -o / --secret-out path: a setup failure (exit 2), never a traceback that
        # exits 1 — which would read as "indicators found"
        print(f"error: {e.strerror or e}: {e.filename or ''}".rstrip(": "), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
