"""Load, validate, and resolve crypto-rule packs for the post-quantum readiness scan.

Canonical packs and the schema ship inside the package at asclepius/data/, so an
installed wheel is self-contained. ASCLEPIUS_PACKS_DIR and ~/.asclepius/packs are also searched.
The working directory is never searched: a scanned tree must not supply the rules.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from yaml.events import AliasEvent

_NAME_RE = re.compile(r"[-_.]+")
PACK_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]*")  # the pack `id` format (see pack.schema.json)
_MAX_PACK_BYTES = 16 * 1024 * 1024  # packs are small; cap guards against parser DoS


def normalize_name(name: str) -> str:
    """PEP 503 normalization, so 'magique-ai', 'magique_ai' compare equal."""
    return _NAME_RE.sub("-", name).strip().lower()


# One canonical ecosystem token regardless of the source spelling, so a crypto dependency's
# `ecosystem` and the manifest type that the scan reads resolve to the SAME ecosystem.
_ECO_ALIASES = {
    "pypi": "pypi",
    "npm": "npm",
    "go": "go", "golang": "go",
    "rubygems": "rubygems", "gem": "rubygems",
    "cargo": "cargo", "crates.io": "cargo", "crates": "cargo",
    "composer": "composer", "packagist": "composer",
    "maven": "maven",
    "nuget": "nuget",
    "hex": "hex",
    "pub": "pub",
    "cocoapods": "cocoapods",
}


def canonical_eco(raw: str) -> str:
    # Coerce a non-str (a hostile pack ecosystem field can be a list, dict or int) to "". Do not
    # crash on .strip(): load_pack must only raise PackError, never AttributeError.
    key = (raw if isinstance(raw, str) else "").strip().lower()
    return _ECO_ALIASES.get(key, key)


@dataclass(frozen=True)
class CryptoRule:
    """A quantum-vulnerable-crypto pattern for `asc pq-scan` (readiness, not compromise)."""

    id: str
    name: str
    patterns: tuple[str, ...]
    status: str = "vulnerable"  # 'vulnerable' (Shor) | 'weakened' (Grover/legacy)
    advice: str = ""
    file_globs: tuple[str, ...] = ()
    # "signature" | "key-establishment" when each pattern names that use; "" when the rule mixes the
    # two (risk.role_for then takes the worse case, key establishment)
    role: str = ""


@dataclass(frozen=True)
class CryptoDependency:
    """A dependency known to provide/use quantum-vulnerable crypto (for `pq-scan` dep awareness)."""

    name: str
    ecosystem: str = ""              # canonical eco ("pypi"/"npm"/…); "" = match any ecosystem
    algorithms: tuple[str, ...] = ()  # the classical algorithms it brings in (RSA, ECDSA, …)
    note: str = ""


@dataclass
class Pack:
    id: str
    name: str
    description: str = ""
    references: list[str] = field(default_factory=list)
    published: str = ""
    crypto_rules: list[CryptoRule] = field(default_factory=list)
    crypto_dependencies: list[CryptoDependency] = field(default_factory=list)
    source_path: Path | None = None  # the file it was loaded from (None when built from a dict)
    # family ("ssh" | "tls" | "tls_protocols") -> status -> fnmatch patterns of algorithm names in
    # settings files. Read by configscan.py: WHICH names are vulnerable is data, the parsing is code.
    config_algorithms: dict[str, dict[str, tuple[str, ...]]] = field(default_factory=dict)


RULE_ROLES = ("signature", "key-establishment")


class PackError(ValueError):
    """Raised when a pack is malformed."""


class _NoAliasLoader(yaml.SafeLoader):
    """SafeLoader that also forbids YAML aliases, blocking billion-laughs expansion bombs."""

    def compose_node(self, parent, index):  # type: ignore[override]
        if self.check_event(AliasEvent):
            raise PackError("YAML aliases are not permitted in packs (anti expansion-bomb)")
        return super().compose_node(parent, index)


def safe_load_yaml(text: str):
    """Parse YAML with no arbitrary objects (SafeLoader) and no aliases (anti-bomb).

    Deeply-nested YAML (`a: [[[[…]]]]`) makes PyYAML's recursive composer raise RecursionError;
    convert it to PackError so a hostile community pack can't crash the tool with a traceback
    (mirrors `_load_json_capped`, which already catches RecursionError on the JSON side)."""
    try:
        return yaml.load(text, Loader=_NoAliasLoader)  # noqa: S506 (SafeLoader subclass)
    except RecursionError as e:
        raise PackError("pack YAML is nested too deeply (possible resource-exhaustion pack)") from e
    except yaml.YAMLError as e:
        # NUL bytes (ReaderError), malformed structure (ScannerError/ParserError), etc. — convert to
        # PackError so EVERY caller (load_pack → asc pq-scan/validate/list-packs) fails closed with a
        # clean message instead of an uncaught traceback (found by fuzzing; CWE-248/CWE-755).
        raise PackError(f"malformed pack YAML: {str(e).splitlines()[0] if str(e) else e}") from e


# ---------------------------------------------------------------------------
# Locating bundled data and the repo
# ---------------------------------------------------------------------------
# Set by the air-gapped binary's bootstrap when the bundled data lives inside a
# zip (zipapp) and has been extracted to a real on-disk dir. None in normal
# installs/checkouts, where the data dir is a real sibling of this module.
_BUNDLED_DATA_OVERRIDE: Path | None = None


def set_bundled_data_dir(path: Path | None) -> None:
    """Point bundled-data resolution at an extracted dir (used by the zipapp bootstrap)."""
    global _BUNDLED_DATA_OVERRIDE
    _BUNDLED_DATA_OVERRIDE = path


def _data_dir() -> Path:
    """The package's bundled data dir (present in source checkouts and wheels)."""
    if _BUNDLED_DATA_OVERRIDE is not None:
        return _BUNDLED_DATA_OVERRIDE
    return Path(__file__).resolve().parent / "data"


def user_packs_dir() -> Path:
    """The per-user pack dir. Its packs override the bundled packs, and $ASCLEPIUS_PACKS_DIR overrides it."""
    return Path.home() / ".asclepius" / "packs"


def builtin_packs_dirs() -> list[Path]:
    dirs: list[Path] = []
    env = os.environ.get("ASCLEPIUS_PACKS_DIR")
    if env:
        dirs.append(Path(env))
    dirs.append(user_packs_dir())   # per-user packs override the bundled packs
    dirs.append(_data_dir() / "packs")
    # NOT the working directory: a scanned (untrusted) tree must never supply the rules (CWE-427).
    seen, out = set(), []
    for d in dirs:
        rp = d.resolve()
        if d.is_dir() and rp not in seen:
            seen.add(rp)
            out.append(d)
    return out


def list_builtin_packs() -> list[Path]:
    found: list[Path] = []
    seen_ids: set[str] = set()
    for d in builtin_packs_dirs():
        for f in sorted(d.glob("*.yaml")):
            if f.name == "TEMPLATE.yaml" or f.stem in seen_ids:
                continue
            seen_ids.add(f.stem)
            found.append(f)
    return found


def find_schema_path() -> Path | None:
    env = os.environ.get("ASCLEPIUS_SCHEMA")
    if env and Path(env).is_file():
        return Path(env)
    bundled = _data_dir() / "pack.schema.json"
    if bundled.is_file():
        return bundled
    return None


def bundled_packs_dir() -> Path:
    return _data_dir() / "packs"


def is_bundled(path: str | os.PathLike[str]) -> bool:
    """True when `path` is a pack file that ships inside the tool."""
    return Path(path).resolve().parent == bundled_packs_dir().resolve()


def _is_path_arg(arg: str) -> bool:
    return "/" in arg or os.sep in arg or arg.lower().endswith((".yaml", ".yml"))


def resolve_pack(arg: str) -> Path:
    """Accept a pack FILE path or a bare pack id ('pq-readiness').

    A bare id resolves ONLY through the pack directories, never as a file in the working directory:
    `asc pq-scan .` runs inside the tree it scans, and a file named `pq-readiness` there must not
    replace the rules (CWE-427). A path is an argument with a separator or a .yaml/.yml suffix."""
    if _is_path_arg(arg):
        p = Path(arg)
        if p.is_file():
            return p
        raise PackError(f"pack file not found: {arg!r}")
    for d in builtin_packs_dirs():
        for ext in (".yaml", ".yml"):
            cand = d / f"{arg}{ext}"
            if cand.is_file():
                return cand
    hint = f" — to load the file in this directory, write ./{arg}" if Path(arg).is_file() else ""
    raise PackError(f"pack not found: {arg!r} (no bundled or installed pack by that id){hint}")


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------
# The fields of the supply-chain attack packs (removed in 0.2.0). A pack that still carries one is
# rejected, so a stale attack pack cannot load as an empty, "clean" crypto-rule pack.
_ATTACK_FIELDS = ("packages", "file_markers", "suspicious_files", "pth_indicators", "persistence",
                  "path_name_globs", "runtime_indicators")


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(x, str) for x in value)


def _crypto_indicator_errors(i: int, it: Any) -> list[str]:
    """Errors for one `crypto_indicators` item. Checked here, not only by the optional jsonschema, so
    from_dict never meets a missing key or a hostile type: load_pack must only raise PackError."""
    if not isinstance(it, dict) or not all(isinstance(it.get(k), str) and it.get(k) for k in ("id", "name")) \
            or not _is_str_list(it.get("patterns")):
        return [f"crypto_indicators[{i}] needs a string 'id' and 'name' and a list of string 'patterns'"]
    errs: list[str] = []
    if "status" in it and it["status"] not in ("vulnerable", "weakened", "safe"):
        # A typo'd status must not fall through to a wrong category at scan time.
        errs.append(f"crypto_indicators[{i}] status must be vulnerable|weakened|safe")
    if "advice" in it and not isinstance(it["advice"], str):
        errs.append(f"crypto_indicators[{i}] 'advice' must be a string")
    if "file_globs" in it and not _is_str_list(it["file_globs"]):
        errs.append(f"crypto_indicators[{i}] 'file_globs' must be a list of strings")
    if "role" in it and it["role"] not in RULE_ROLES:
        errs.append(f"crypto_indicators[{i}] role must be signature|key-establishment")
    return errs


CONFIG_FAMILIES = ("ssh", "tls", "tls_protocols")
# "selector": a cipher-string keyword (HIGH, ALL, DEFAULT, AES256) that EXPANDS to cipher suites with
# classical key exchange — reported as quantum-vulnerable; it fails a gate (the use is certain).
CONFIG_STATUSES = ("vulnerable", "weakened", "safe", "selector", "neutral")


def _config_algorithm_errors(table: Any) -> list[str]:
    """Errors for `config_algorithms`. Checked without jsonschema too: load_pack only raises PackError."""
    if not isinstance(table, dict):
        return ["'config_algorithms' must be a mapping"]
    errs: list[str] = []
    for family, statuses in table.items():
        if family not in CONFIG_FAMILIES:
            errs.append(f"config_algorithms: unknown family {family!r} (known: {', '.join(CONFIG_FAMILIES)})")
        elif not isinstance(statuses, dict):
            errs.append(f"config_algorithms.{family} must be a mapping of status to a list of names")
        else:
            for status, names in statuses.items():
                if status not in CONFIG_STATUSES:
                    errs.append(f"config_algorithms.{family}: unknown status {status!r} "
                                f"(known: {', '.join(CONFIG_STATUSES)})")
                elif not _is_str_list(names):
                    errs.append(f"config_algorithms.{family}.{status} must be a list of strings")
    return errs


def _structural_errors(data: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(data, dict):
        return ["pack must be a mapping"]
    for key in ("id", "name"):
        if not data.get(key) or not isinstance(data.get(key), str):
            errs.append(f"missing or non-string required field: {key!r}")
    if isinstance(data.get("id"), str) and not PACK_ID_RE.fullmatch(data["id"]):
        errs.append("'id' must be lowercase letters, digits, and hyphens")
    for fld in _ATTACK_FIELDS:
        if fld in data:
            errs.append(f"'{fld}' is a supply-chain field (not supported since 0.2.0)")
    refs = data.get("references")
    if refs is not None and not _is_str_list(refs):
        # A bare string would shred into characters in from_dict's list().
        errs.append("'references' must be a list of strings")
    ci = data.get("crypto_indicators")
    if ci is not None:
        if not isinstance(ci, list):
            errs.append("'crypto_indicators' must be a list")
        else:
            for i, it in enumerate(ci):
                errs.extend(_crypto_indicator_errors(i, it))
    if data.get("config_algorithms") is not None:
        errs.extend(_config_algorithm_errors(data["config_algorithms"]))
    cd = data.get("crypto_dependencies")
    if cd is not None:
        if not isinstance(cd, list):
            errs.append("'crypto_dependencies' must be a list")
        else:
            for i, it in enumerate(cd):
                if not isinstance(it, dict) or not it.get("name") or not isinstance(it["name"], str):
                    errs.append(f"crypto_dependencies[{i}] needs a 'name'")
                    continue
                # type-check optional fields here too (not only via the optional jsonschema), so
                # from_dict's tuple()/canonical_eco() can't crash on a hostile type (e.g. a community
                # pack with `algorithms: 123` or `ecosystem: 456`) — load_pack must only raise PackError.
                algos = it.get("algorithms")
                if algos is not None and not _is_str_list(algos):
                    errs.append(f"crypto_dependencies[{i}] 'algorithms' must be a list of strings")
                if "ecosystem" in it and not isinstance(it["ecosystem"], str):
                    errs.append(f"crypto_dependencies[{i}] 'ecosystem' must be a string")
                if "note" in it and not isinstance(it["note"], str):
                    errs.append(f"crypto_dependencies[{i}] 'note' must be a string")
    return errs


def validate_data(data: Any) -> list[str]:
    """Return a list of error strings (empty = valid). Uses jsonschema if available."""
    errs = _structural_errors(data)
    if errs:
        return errs
    schema_path = find_schema_path()
    if schema_path is None:
        return errs
    try:
        import jsonschema  # type: ignore
    except ImportError:
        return errs
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    for e in sorted(validator.iter_errors(data), key=lambda e: list(e.path)):
        loc = "/".join(str(p) for p in e.path) or "<root>"
        errs.append(f"{loc}: {e.message}")
    return errs


# ---------------------------------------------------------------------------
# Construction
# ---------------------------------------------------------------------------
def from_dict(data: dict[str, Any]) -> Pack:
    errs = validate_data(data)
    if errs:
        raise PackError("invalid pack:\n  - " + "\n  - ".join(errs))
    crypto_rules = [
        CryptoRule(
            id=it["id"],
            name=it["name"],
            patterns=tuple(it.get("patterns") or ()),
            status=it.get("status", "vulnerable"),
            advice=it.get("advice", ""),
            file_globs=tuple(it.get("file_globs") or ()),
            role=it.get("role", ""),
        )
        for it in (data.get("crypto_indicators") or [])
    ]
    crypto_deps = [
        CryptoDependency(
            name=it["name"],
            ecosystem=canonical_eco(it.get("ecosystem", "")),
            algorithms=tuple(it.get("algorithms") or ()),
            note=it.get("note", ""),
        )
        for it in (data.get("crypto_dependencies") or [])
    ]
    return Pack(
        id=data["id"],
        name=data["name"],
        description=data.get("description", ""),
        references=list(data.get("references") or []),
        published=data.get("published", ""),
        crypto_rules=crypto_rules,
        crypto_dependencies=crypto_deps,
        config_algorithms={family: {status: tuple(names) for status, names in statuses.items()}
                           for family, statuses in (data.get("config_algorithms") or {}).items()},
    )


def load_pack(path: str | os.PathLike[str]) -> Pack:
    p = Path(path)
    if p.stat().st_size > _MAX_PACK_BYTES:
        raise PackError(f"pack file too large (> {_MAX_PACK_BYTES} bytes): {p}")
    data = safe_load_yaml(p.read_text(encoding="utf-8"))
    pack = from_dict(data)
    pack.source_path = p
    return pack


def pack_sha256(path: str | os.PathLike[str]) -> str:
    """Lowercase hex SHA-256 of the pack file bytes (names the exact rules a result came from)."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
