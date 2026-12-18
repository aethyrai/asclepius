"""The status file: the state of each finding (open, accepted, in progress, done), kept offline.

The scan is stateless; a team's decisions are not. The status file keeps them beside the code,
keyed by a FINGERPRINT that does not change when a line moves: the rule text of the finding, its
path relative to the scan root, and the text of its line (spaces collapsed), never the line number.
Two findings with the same three values get `#2`, `#3`, … in line order.

Rules:
- Only `--status FILE` loads a status file. The scanned tree never supplies one (it is untrusted).
- A state never changes a category, a gate or quantum_ready. "accepted" is a decision of a person,
  not a fix; "done" on a finding that the scan still finds is shown as such.
- A malformed file is an error (exit 2), never "no state".
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any

import yaml

from asclepius import engine, packs
from asclepius.engine import Finding

MAX_BYTES = 2 * 1024 * 1024
STATES = ("open", "accepted", "in-progress", "done")
FINGERPRINT = re.compile(r"fp:[0-9a-f]{16}(?:#[0-9]{1,6})?")
_KEYS = frozenset(("id", "status", "owner", "note", "detail", "location"))
_MAX_OWNER, _MAX_NOTE, _MAX_INFO = 128, 1000, 2000
_TO_TRACK = ("quantum-vulnerable", "quantum-weakened", "quantum-dependency")
_LINE = re.compile(r"(.+):([0-9]+)", re.DOTALL)


class StatusError(ValueError):
    pass


def _split(location: str) -> tuple[str, int | None]:
    m = _LINE.fullmatch(location)
    if m and not os.path.isfile(location):
        return m.group(1), int(m.group(2))
    return location, None


def fingerprints(findings: list[Finding], root: str) -> list[str]:
    """One fingerprint for each finding, in the order of `findings`."""
    texts: dict[str, list[str]] = {}
    bases: list[tuple[str, int]] = []
    for f in findings:
        path, line = _split(f.location)
        try:
            rel = os.path.relpath(path, root).replace(os.sep, "/")
        except ValueError:                     # another drive (Windows): keep the path
            rel = path
        text = ""
        if line is not None:
            if path not in texts:
                texts[path] = list((engine._read_text_capped(path) or "").splitlines())
            lines = texts[path]
            text = " ".join(lines[line - 1].split()) if 0 < line <= len(lines) else ""
        digest = hashlib.sha256(f"{f.detail}\0{rel}\0{text}".encode("utf-8", "surrogatepass")).hexdigest()[:16]
        bases.append((f"fp:{digest}", line or 0))
    # equal bases: numbered in line order, so the numbers do not depend on the order of the scan
    out = [b for b, _ in bases]
    groups: dict[str, list[int]] = {}
    for i, (b, _) in enumerate(bases):
        groups.setdefault(b, []).append(i)
    for b, idx in groups.items():
        for n, i in enumerate(sorted(idx, key=lambda i: (bases[i][1], findings[i].location)), 1):
            out[i] = b if n == 1 else f"{b}#{n}"
    return out


def _read(path: str) -> tuple[dict[str, Any], str]:
    p = Path(path)
    try:
        if not p.is_file():
            raise StatusError(f"status file not found: {path}")
        if p.stat().st_size > MAX_BYTES:
            raise StatusError(f"status file {path} is larger than {MAX_BYTES} bytes")
        raw = p.read_bytes()
    except OSError as e:
        raise StatusError(f"status file {path} cannot be read: {e.strerror or e}") from e
    try:
        data = packs.safe_load_yaml(raw.decode("utf-8"))
    except (packs.PackError, UnicodeDecodeError) as e:
        raise StatusError(f"status file {path}: {e}") from e
    _check(data, path)
    return data, "sha256:" + hashlib.sha256(raw).hexdigest()


def _check(data: object, path: str) -> None:
    def bad(why: str) -> StatusError:
        return StatusError(f"status file {path}: {why}")
    if not isinstance(data, dict) or not set(data) <= {"version", "findings"}:
        raise bad("the file must be a mapping with `version` and `findings`")
    if data.get("version", 1) != 1:
        raise bad("unknown version (this tool reads version 1)")
    items = data.get("findings") or []
    if not isinstance(items, list):
        raise bad("`findings` must be a list")
    seen: set[str] = set()
    for e in items:
        if not isinstance(e, dict) or not set(e) <= _KEYS:
            raise bad(f"an entry may have only the keys {sorted(_KEYS)}")
        fp = e.get("id")
        if not isinstance(fp, str) or not FINGERPRINT.fullmatch(fp):
            raise bad(f"`id` must be a fingerprint of the scan (fp:…): {fp!r}")
        if fp in seen:
            raise bad(f"the id {fp} is in the file twice")
        seen.add(fp)
        if e.get("status") not in STATES:
            raise bad(f"`status` of {fp} must be one of {', '.join(STATES)}")
        for key, cap in (("owner", _MAX_OWNER), ("note", _MAX_NOTE), ("detail", _MAX_INFO), ("location", _MAX_INFO)):
            if key in e and (not isinstance(e[key], str) or len(e[key]) > cap):
                raise bad(f"`{key}` of {fp} must be text of at most {cap} characters")


def entry_status(e: dict) -> dict[str, str]:
    """The `status` of a finding in an output: the state, and the owner and note when given."""
    out = {"state": e["status"]}
    for key in ("owner", "note"):
        if e.get(key):
            out[key] = e[key]
    return out


def load(path: str) -> tuple[dict[str, dict[str, str]], str]:
    """({fingerprint: status}, sha256 of the file). Raises StatusError."""
    data, sha = _read(path)
    return {e["id"]: entry_status(e) for e in data.get("findings") or []}, sha


def tracking(findings: list[Finding], entries: dict[str, dict[str, str]], path: str, sha: str) -> dict:
    """The count block of an output: the states of the findings that the file names, the entries
    whose finding the scan did not find (fixed or gone), and "done" findings that are still found."""
    found = {f.fingerprint for f in findings}
    counts: dict[str, int] = dict.fromkeys(STATES, 0)
    for f in findings:
        if f.fingerprint in entries:
            counts[entries[f.fingerprint]["state"]] += 1
    return {"path": path, "sha256": sha, "entries": len(entries), "open": counts["open"],
            "accepted": counts["accepted"], "in_progress": counts["in-progress"],
            # an entry marked done whose finding the scan still finds: the fix is not in this tree
            "done_but_found": counts["done"], "not_found": sum(1 for k in entries if k not in found)}


def dump(data: dict) -> str:
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=1000)


def write(path: str, findings: list[Finding]) -> int:
    """Add each finding to fix that the file does not name yet, as `open`. An entry that is there
    stays as it is. Returns the number of entries added."""
    data: dict[str, Any] = _read(path)[0] if Path(path).exists() else {"version": 1, "findings": []}
    items = list(data.get("findings") or [])
    have = {e["id"] for e in items}
    added = 0
    for f in findings:
        if f.category in _TO_TRACK and f.fingerprint and f.fingerprint not in have:
            items.append({"id": f.fingerprint, "status": "open", "owner": "", "note": "",
                          "detail": f.detail[:_MAX_INFO], "location": f.location[:_MAX_INFO]})
            have.add(f.fingerprint)
            added += 1
    Path(path).write_text(dump({"version": 1, "findings": items}), encoding="utf-8")
    return added
