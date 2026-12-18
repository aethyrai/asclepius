"""The scanning engine. Read-only: it only inspects the filesystem and metadata."""

from __future__ import annotations

import ast
import base64
import binascii
import dataclasses
import fnmatch
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from asclepius.packs import CryptoDependency, CryptoRule, Pack, normalize_name

# category -> severity
SEVERITY = {
    "quantum-vulnerable": "high",   # Shor-breakable (RSA/ECC/DH/DSA)
    "quantum-weakened": "info",     # Grover-weakened / legacy
    "quantum-safe": "info",         # already post-quantum (ML-KEM/ML-DSA/...) — a positive
    "quantum-dependency": "info",   # a declared dependency that brings in classical crypto (advisory)
}

# pq-scan crypto-rule status -> finding category.
_CRYPTO_STATUS_CAT = {
    "vulnerable": "quantum-vulnerable",
    "weakened": "quantum-weakened",
    "safe": "quantum-safe",
}

_MAX_CRYPTO_HITS_PER_RULE_FILE = 5
# Directories never worth walking for a crypto inventory: version control, dependency trees,
# virtualenvs, and — critically — build/cache outputs, which dominate disk on real machines (a
# single Rust `target/` or Next.js `.next/` can be tens of GB and would otherwise make a scan of a
# project root crawl for many minutes). Skipping them is correct (compiled output, not source) and is
# DISCLOSED in `asc attest`'s signed coverage, so the determination is never silently overstated.
_CRYPTO_SKIP_DIRS = {
    # version control / dependencies / virtualenvs
    ".git", ".hg", ".svn", "node_modules", "vendor", ".venv", "venv",
    # build outputs (Rust/JVM `target`, Next/Nuxt/Svelte/Angular, generic build/dist/out)
    "target", "build", "dist", "out", ".next", ".nuxt", ".svelte-kit", ".angular", ".output",
    # tool / test / framework caches
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".gradle",
    ".turbo", ".parcel-cache", ".terraform", ".nyc_output", "coverage", "Pods", ".cargo",
    # installed third-party Python packages (conda / system layouts that have no pyvenv.cfg)
    "site-packages",
}
# Directories recognised by what they CONTAIN, whatever they're named: a Python virtualenv
# (`pyvenv.cfg` — `.venv-train`, `env-gpu`, …) holds third-party packages, and a CMake build tree
# (`CMakeCache.txt` — e.g. ESP-IDF's `build-release/`) holds generated output. Neither is code you
# migrate. The native accelerator applies the same markers.
_CRYPTO_SKIP_MARKERS = ("pyvenv.cfg", "CMakeCache.txt")
_CRYPTO_MAX_DEPTH = 12  # crypto/cert walk depth — disclosed in `asc attest` so signed evidence is honest about scope
def suppressed_lines(roots: list[str], pack: Pack | None = None) -> list[str]:
    """Sorted `path:line` of each line where a suppression marker (`pq-allow`, `pq-ignore`, `nopq`,
    `noqa: pq`) HIDES a finding of the pattern rules: the line carries the marker and a rule of
    `pack` matches it. A marker on a line with no crypto hides nothing and is not listed. With no
    pack, every line that carries a marker is listed.

    The caller DISCLOSES these lines in each output and in the signed coverage, and a signed
    statement is not "ready" while one exists: a suppression with no trace would let a tree read as
    clean (CWE-693). Same pruning, depth and read cap as the crypto scan."""
    compiled: list[tuple[CryptoRule, re.Pattern]] = []
    for rule in (pack.crypto_rules if pack else ()):
        if rule.status == "safe" or any(_is_risky_regex(p) for p in rule.patterns):
            continue
        try:
            compiled.append((rule, re.compile("|".join(f"(?:{p})" for p in rule.patterns), re.IGNORECASE)))
        except re.error:
            continue
    out: list[str] = []
    for root in roots:
        rp = Path(root)
        if not rp.is_dir():
            continue
        for dirpath, dirnames, filenames in _walk_bounded(rp, _CRYPTO_MAX_DEPTH):
            _crypto_prune(dirpath, dirnames)
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                text = _read_text_capped(full)
                if text is None or "pq" not in text.lower() or _is_rule_definition(fn, text):
                    continue
                rules = [rx for rule, rx in compiled if _glob_ok(rule, fn)]
                for lineno, line in enumerate(text.splitlines(), 1):
                    if len(line) <= _MAX_LINE and _line_is_suppressed(line) and (
                            pack is None or any(rx.search(line) for rx in rules)):
                        out.append(f"{full}:{lineno}")
    return sorted(out)


_CERT_GLOBS = ("*.pem", "*.crt", "*.cer", "*.der", "*.csr", "*.key",
               "*.p12", "*.pfx", "*.pkcs12", "*.jks", "*.keystore", "*.bks",
               "*.asc", "*.gpg", "*.pgp", "*.p7s", "*.p7m", "*.p7b", "*.p7c")
_PGP_GLOBS = ("*.asc", "*.gpg", "*.pgp")
_PKCS7_GLOBS = ("*.p7s", "*.p7m", "*.p7b", "*.p7c")
_PKCS12_GLOBS = ("*.p12", "*.pfx", "*.pkcs12")
_KEYSTORE_GLOBS = ("*.jks", "*.keystore", "*.bks")
_MAX_CERT_BYTES = 1024 * 1024  # certificates/keys are small
_MAX_PKCS7_CERTS = 50          # certificates read from one PKCS#7 bundle
# Certs valid past this date outlive the projected cryptographically-relevant-quantum-computer
# horizon (NIST transition window), so their classical keys are a harvest-now-decrypt-later
# liability today. Fixed (not "now") so findings are deterministic and testable.
_PQ_HORIZON = date(2030, 1, 1)
_MAX_LINE = 8192               # skip pathological long lines (minified blobs / ReDoS fuel)

# Migration relevance of a finding's FILE. A crypto term that appears in source code (or in a
# certificate) is something you migrate; the SAME term in a README, a design doc, a build log, a test
# fixture, or a lockfile is a true *mention*, not live *usage*. Tiering by this turns a noisy estate
# inventory (80% docs/logs) into an actionable worklist — without dropping the mentions as context.
_SOURCE_EXTS = frozenset((
    ".py", ".pyi", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".c", ".h",
    ".cc", ".cpp", ".hpp", ".cxx", ".rb", ".php", ".swift", ".cs", ".kt", ".kts", ".scala", ".sh",
    ".bash", ".zsh", ".sol", ".vue", ".svelte", ".m", ".mm", ".dart", ".ex", ".exs", ".erl", ".clj",
    ".adb", ".ads", ".pl", ".pm", ".lua", ".r", ".jl", ".hs", ".ml", ".fs", ".groovy", ".gradle",
))
_CERT_EXTS = frozenset((
    ".pem", ".crt", ".cer", ".der", ".csr", ".key", ".p12", ".pfx", ".pkcs12", ".jks", ".keystore",
    ".bks", ".pub", ".asc", ".gpg", ".pgp", ".p7s", ".p7m", ".p7b", ".p7c",
))
_DOC_EXTS = frozenset((".md", ".markdown", ".rst", ".txt", ".adoc", ".puml", ".html", ".htm", ".tex"))
_CONFIG_EXTS = frozenset((
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".xml", ".lock", ".properties", ".env",
))
_LOCKFILE_NAMES = frozenset((
    "cargo.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "go.sum",
    "gemfile.lock", "composer.lock",
))
# Path segments whose contents exercise crypto rather than ship it: tests, fixtures, benchmarks
# (e.g. a classical-vs-PQ comparison bench) and known-answer test vectors.
_TEST_SEGMENTS = frozenset((
    "test", "tests", "__tests__", "fixtures", "testdata", "e2e",
    "bench", "benches", "benchmark", "benchmarks", "test-vectors", "test_vectors", "testvectors",
))
# Infrastructure as code: a key that Terraform creates or a certificate that cert-manager issues is
# live use. By extension, by file name, and for a config file (YAML, JSON, ...) by a folder name.
_INFRA_EXTS = frozenset((".tf", ".tfvars", ".tfstate", ".hcl", ".bicep", ".pp", ".sls", ".nomad",
                         ".jsonnet", ".libsonnet"))
_INFRA_NAMES = frozenset(("dockerfile", "containerfile", "docker-compose.yml", "docker-compose.yaml",
                          "compose.yml", "compose.yaml", "kustomization.yaml", "kustomization.yml",
                          "chart.yaml", "values.yaml"))
_INFRA_SEGMENTS = frozenset((
    "k8s", "kubernetes", "helm", "charts", "manifests", "deploy", "deployment", "deployments", "ansible",
    "playbooks", "roles", "terraform", "cloudformation", "cfn", "infra", "infrastructure", "kustomize",
    "overlays", "argocd", "flux", "pulumi",
))
# The actionable tier for migration planning: live crypto you can change.
ACTIONABLE_RELEVANCE = frozenset(("source", "cert", "settings", "infra"))
_DOC_SEGMENTS = frozenset(("docs", "doc", "documentation", "examples", "example", "samples", "sample"))
# Every finding detail of the settings reader (configscan.py) starts with one of these.
SETTINGS_PREFIXES = ("SSH: ", "TLS: ")


# The kind of work that removes a finding. From what the scan saw, never from a guess at the code.
FIX_TYPES = ("config", "reissue", "code", "upgrade")


def fix_type(f: Finding) -> str | None:
    """"upgrade" a library, "reissue" a certificate or key, change a setting ("config": a settings
    directive, infrastructure as code, a config file) or change "code". None for a finding that
    needs no fix (quantum-safe)."""
    if f.category == "quantum-dependency":
        return "upgrade"
    if f.category not in ("quantum-vulnerable", "quantum-weakened"):
        return None
    if f.target == "certs":
        return "reissue"
    rel = finding_relevance(f.location, f.detail)
    if rel in ("settings", "infra", "config"):
        return "config"
    return "reissue" if rel == "cert" else "code"


def finding_relevance(location: str, detail: str = "") -> str:
    """Classify a finding's file for migration relevance:
    'source' | 'cert' | 'settings' | 'infra' (actionable) · 'test' | 'doc' | 'config' | 'data' (mentions).

    'settings' is a PARSED directive of an SSH/TLS settings file (pass the finding `detail`): it is
    a live setting, not a mention of an algorithm in some config file.
    """
    path = location.split(":", 1)[0].lower()
    base = path.rsplit("/", 1)[-1]
    dot = base.rfind(".")
    ext = base[dot:] if dot > 0 else ""
    if base in _LOCKFILE_NAMES or ext == ".lock":
        return "config"
    segs = path.split("/")
    if (any(s in _TEST_SEGMENTS for s in segs)
            or base.startswith(("test_", "test-")) or "_test." in base or ".test." in base
            or ".spec." in base):
        return "test"
    if detail.startswith(SETTINGS_PREFIXES):
        # a settings example under a documents folder is a mention, not a live setting
        return "doc" if any(seg in _DOC_SEGMENTS for seg in segs) else "settings"
    if ext in _CERT_EXTS:
        return "cert"
    if ext in _SOURCE_EXTS:
        return "source"
    in_docs = any(seg in _DOC_SEGMENTS for seg in segs)
    if ext in _INFRA_EXTS or base in _INFRA_NAMES or base.startswith(("dockerfile.", "containerfile.")):
        return "doc" if in_docs else "infra"     # an example under docs/ is a mention
    if ext in _DOC_EXTS:
        return "doc"
    if ext in _CONFIG_EXTS:
        return "infra" if not in_docs and any(seg in _INFRA_SEGMENTS for seg in segs[:-1]) else "config"
    return "data"
# Catastrophic-backtracking detector for UNTRUSTED rule patterns (a hostile pack must not be able
# to hang the scanner). Two exponential families, both = an UNBOUNDED quantifier [*+{] applied to a
# group that is itself ambiguous:
#   1) the group contains a quantifier:      (a+)+   (a*)*   (.*x){2,}
#   2) the group contains an alternation:    (a|a)*  (a|ab)+ (x|x){2,}
# Family 2 was a real bypass: the old guard only saw family 1, so `(a|a)*b` sailed through and hung
# the per-line scan. Bounded quantifiers (?, {n}, {n,m}) don't blow up; we accept over-flagging a
# benign (abc|def)+ since a skipped rule is fail-safe (the pattern is dropped, never run).
_NESTED_QUANT = re.compile(r"\([^()]*[*+][^()]*\)[*+{]")
_ALT_QUANT = re.compile(r"\([^()]*\|[^()]*\)[*+{]")


def _is_risky_regex(pattern: str) -> bool:
    return bool(_NESTED_QUANT.search(pattern) or _ALT_QUANT.search(pattern))

_MAX_WALK_DEPTH = 10
_PRUNE_DIRS = {".git", ".hg", ".svn"}

# Inline suppression: a line carrying one of these directives opts that match out of pq-scan, the
# way a linter's "noqa" comment does — so a team can annotate "this classical crypto is intentional /
# tracked" during a migration without polluting a policy file. Works with any comment syntax
# (`# pq-allow: TICKET-9`, `// nopq`, `<!-- pq-ignore -->`). The tokens are WORD-BOUNDED (no
# adjacent letter/digit/underscore) so a stray substring inside an identifier — e.g. `nopq_key`
# or `enqueue` — can NOT silently suppress a real finding (a false-negative hole, found in review).
_SUPPRESS_RE = re.compile(r"(?<![a-z0-9_])(?:pq-allow|pq-ignore|nopq|noqa:\s*pq)(?![a-z0-9_])",
                          re.IGNORECASE)
# Leading comment markers across the languages we scan — a match that starts a comment line is
# reported at LOW confidence (it may be dead/example code, not a live call).
# A pack file defines the rules as a real YAML key (`crypto_indicators:`), so require the key form
# (not a bare substring) — else any doc/source merely *mentioning* the word would be skipped.
_PACK_KEY_RE = re.compile(r"(?m)^\s*crypto_indicators\s*:")


def _split_lines(text: str) -> list[str]:
    """Split on '\\n' only (dropping a trailing '\\r'), the way editors and compilers count lines —
    so a `file:line` in a finding is the line a reader will open. NOT str.splitlines(), which also
    breaks on \\f \\v \\x1c-\\x1e \\x85 \\u2028 \\u2029 and would shift every subsequent line number in a
    file containing one (form feeds are common in older C). The native accelerator uses the same rule;
    tests/test_native_parity.py holds the two in lockstep."""
    return [ln[:-1] if ln.endswith("\r") else ln for ln in text.split("\n")]


def _line_is_suppressed(line: str) -> bool:
    return bool(_SUPPRESS_RE.search(line))


# --- match confidence --------------------------------------------------------------------------------
# A rule hit is "high" (actionable: live crypto to migrate) unless its CONTEXT says it's a mention:
# a comment/docstring, prose in a string, a filename deny-list / regex alternation, a Rust test module,
# or a file-level fallback on over-long (generated) lines. Low hits are still REPORTED — recall is
# unchanged — they just leave the migration worklist. The native accelerator implements the same
# rules (asclepius-core/src/lib.rs); tests/test_native_parity.py holds the two in lockstep.
_HASH_COMMENT_EXTS = frozenset((
    ".py", ".pyi", ".sh", ".bash", ".zsh", ".rb", ".pl", ".pm", ".r", ".yaml", ".yml", ".toml",
    ".conf", ".cfg", ".ex", ".exs", ".jl", ".tf", ".nix", ".ps1", ".php",
))
_SLASH_COMMENT_EXTS = frozenset((
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".c", ".h", ".cc", ".cpp",
    ".hpp", ".cxx", ".cs", ".kt", ".kts", ".scala", ".swift", ".dart", ".php", ".sol", ".groovy",
    ".gradle", ".vue", ".svelte", ".m", ".mm", ".proto", ".zig",
))
# where a leading `#` is code (preprocessor / attributes), not a comment
_HASH_IS_CODE_EXTS = frozenset((".c", ".h", ".cc", ".cpp", ".hpp", ".cxx", ".m", ".mm", ".rs", ".cs"))
_DASH_COMMENT_EXTS = frozenset((".sql", ".lua", ".hs", ".adb", ".ads", ".elm"))
_SEMI_COMMENT_EXTS = frozenset((".clj", ".cljs", ".el", ".lisp", ".scm", ".asm", ".s", ".ini"))
_PCT_COMMENT_EXTS = frozenset((".tex", ".erl", ".hrl", ".m"))
_TRIPLE_QUOTES = ('"' * 3, "'" * 3)
_UI_OPTION_MARKERS = ("<selectitem", "<option", "<menuitem", "label:")
_SYMMETRIC_LITERAL = re.compile(r"""["'`](?:aes|chacha20|3des|des-|blowfish|camellia)[^"'`]{0,40}["'`]""",
                                re.IGNORECASE)
_RUST_TEST_ATTRS = ("#[cfg(test)]", "#[cfg(kani)]")


def _file_ext(fn: str) -> str:
    low = fn.lower()
    i = low.rfind(".")
    return low[i:] if i > 0 else ""


def _comment_syntax(fn: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(line-start comment prefixes, inline comment markers) for a file, by extension. `--`, `;`
    and `%` open comments only in the languages that use them (a shell `--flag` line is code), and a
    leading `#` is code in C/C++/Obj-C/C#/Rust (preprocessor directives, attributes)."""
    ext = _file_ext(fn)
    prefixes = ["//", "/*", "*", "<!--"]
    if ext not in _HASH_IS_CODE_EXTS:
        prefixes.append("#")
    if ext in _DASH_COMMENT_EXTS:
        prefixes.append("--")
    if ext in _SEMI_COMMENT_EXTS:
        prefixes.append(";")
    if ext in _PCT_COMMENT_EXTS:
        prefixes.append("%")
    inline = []
    if ext in _HASH_COMMENT_EXTS:
        inline.append("#")
    if ext in _SLASH_COMMENT_EXTS:
        inline.append("//")
    return tuple(prefixes), tuple(inline)


def _line_context(fn: str, lines: list[str]) -> list[bool]:
    """Per-line "not live code" flags that need FILE state: Python triple-quoted text (docstrings and
    multi-line string literals) and Rust test/proof modules (everything from the first
    `#[cfg(test)]` / `#[cfg(kani)]`, which by convention closes the file)."""
    ext = _file_ext(fn)
    flags = [False] * len(lines)
    if ext in (".py", ".pyi"):
        state: str | None = None
        for i, line in enumerate(lines):
            flags[i] = state is not None or line.lstrip().startswith(_TRIPLE_QUOTES)
            pos = 0
            while True:
                if state is None:
                    found = [x for x in (line.find(q, pos) for q in _TRIPLE_QUOTES) if x >= 0]
                    if not found:
                        break
                    at = min(found)
                    state = line[at:at + 3]
                else:
                    at = line.find(state, pos)
                    if at < 0:
                        break
                    state = None
                pos = at + 3
    elif ext == ".rs":
        for i, line in enumerate(lines):
            if line.lstrip().startswith(_RUST_TEST_ATTRS):
                flags[i:] = [True] * (len(lines) - i)
                break
    return flags


def _match_confidence(fn: str, line: str, start: int, end: int, in_context: bool) -> str:
    """'low' when the match is a mention rather than live crypto (see the block comment above)."""
    if in_context:
        return "low"
    prefixes, inline = _comment_syntax(fn)
    if line.lstrip().startswith(prefixes):
        return "low"
    pre, post = line[:start], line[end:]
    for marker in inline:  # a trailing comment that opens before the match
        i = pre.find(marker)
        while i >= 0:
            if i == 0 or pre[i - 1] in " \t":
                return "low"
            i = pre.find(marker, i + 1)
    # a filename deny-list (`id_ed25519`) or a regex alternation (`(rsa|ecdsa|ed25519)`)
    if pre[-3:] in ("id_", "Id_", "iD_", "ID_") or (pre.endswith(("|", "(")) and post.startswith(("|", ")"))):
        return "low"
    in_string = False
    for q in ('"', "'", "`"):  # prose inside a string literal: an error/log/help message, UI copy
        if pre.count(q) % 2 == 1 and q in post:
            in_string = True
            words = line[pre.rfind(q) + 1:end + post.index(q)].split()
            if len(words) >= 3 and not any(w.startswith("-") or "$(" in w or "`" in w for w in words):
                return "low"  # ...but a quoted COMMAND (`-flags`, `$(...)`, backticks) is still code
    low = line.lower()
    # UI option markup (a menu of algorithms): the crypto that consumes the choice is flagged where it runs
    if any(tag in low for tag in _UI_OPTION_MARKERS):
        return "low"
    # an algorithm CATALOG: the name is a string literal on a line that also lists a symmetric cipher
    # as a literal (`['RSA', 'AES', 'ECDSA']`, `'AES-256-GCM' | 'RSA-4096'`) — a type/enum/UI list, since
    # no crypto API takes RSA and AES in one argument. (HS256 is HMAC, not a cipher: JWT allow-lists stay.)
    if in_string and _SYMMETRIC_LITERAL.search(line):
        return "low"
    return "high"


# A file that DEFINES detection rules (an asclepius pack or this schema) trips every rule with its
# own pattern text — a self-referential false positive. Skip those by signature, not by hardcoded
# path, so it also covers community packs and vendored copies.
def _is_rule_definition(fn: str, text: str) -> bool:
    low = fn.lower()
    if low.endswith(".pack.sh") or low.endswith("pack.schema.json"):
        return True
    if low.endswith((".yaml", ".yml")) and _PACK_KEY_RE.search(text):
        return True
    return False


@dataclass(frozen=True)
class Finding:
    target: str
    category: str
    detail: str
    location: str = ""
    ecosystem: str = ""   # "pypi" | "npm" | … for package-match findings; "" when N/A
    pack_id: str = ""     # which pack produced it (stamped after the scan)
    confidence: str = "high"  # "high" (parsed key/AST/dependency manifest) | "low" (bare
    #                           regex on a line that may be a comment/string/doc example)
    # the use that the rule names: "signature" | "key-establishment" | "" (mixed or unknown). Read by
    # risk.role_for; not an output field (the exposure block states the role) and not part of ==.
    role: str = field(default="", compare=False)
    # the inventory record of a parsed certificate (`certificate_record`), else None. Not part of ==.
    certificate: dict | None = field(default=None, compare=False)
    # the stable id of the finding (status.fingerprints), set by the scan of a tree. Not part of ==.
    fingerprint: str = field(default="", compare=False)
    # a crypto library that a lock file names and no manifest of its folder declares. Not part of ==.
    transitive: bool = field(default=False, compare=False)
    # NB: ecosystem/pack_id/confidence participate in the auto-generated __eq__/__hash__.
    # Baseline identity intentionally uses policy.finding_key (category/detail/location), NOT
    # ==, so it is unaffected. Don't dedup findings with set()/== across packs without care.

    @property
    def severity(self) -> str:
        return SEVERITY.get(self.category, "info")


def _crypto_prune(dirpath: str, dirnames: list[str]) -> None:
    """Drop, in place, the subdirectories a PQ-readiness walk must not descend into."""
    dirnames[:] = [d for d in dirnames if d not in _CRYPTO_SKIP_DIRS
                   and not any(os.path.exists(os.path.join(dirpath, d, m)) for m in _CRYPTO_SKIP_MARKERS)]


def unreadable_paths(roots: list[str], sample: int = 20) -> tuple[int, list[str]]:
    """(count, first `sample` paths) of directories and regular files under `roots` that a PQ walk
    could NOT read — permission denied, vanished mid-walk. The scan walks skip these silently, so
    they are counted here and DISCLOSED: an unreadable path is uncertain, never clean (CWE-1230).
    Same depth bound and pruning as the crypto walk; symlinks are not followed (the scan skips
    them by design, so they are not "unreadable")."""
    count = 0
    out: list[str] = []

    def note(path: str) -> None:
        nonlocal count
        count += 1
        if len(out) < sample:
            out.append(path)

    stack = [(str(Path(r).resolve()), 0) for r in roots if Path(r).is_dir()]
    while stack:
        d, depth = stack.pop()
        try:
            entries = list(os.scandir(d))
        except OSError:
            note(d)
            continue
        subdirs = []
        for e in entries:
            try:
                if e.is_dir(follow_symlinks=False):
                    subdirs.append(e.name)
                elif e.is_file(follow_symlinks=False) and not os.access(e.path, os.R_OK):
                    note(e.path)
            except OSError:
                note(e.path)
        if depth >= _CRYPTO_MAX_DEPTH:
            continue  # the crypto walk scans files here but doesn't descend further
        _crypto_prune(d, subdirs)
        stack.extend((os.path.join(d, n), depth + 1) for n in subdirs)
    return count, sorted(out)


def _walk_bounded(root: Path, max_depth: int):
    """os.walk that prunes below max_depth and skips VCS dirs. Ignores permission errors."""
    root = root.resolve()
    base_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root, onerror=lambda _e: None):
        depth = len(Path(dirpath).parts) - base_depth
        if depth >= max_depth:
            dirnames[:] = []
        dirnames[:] = [d for d in dirnames if d not in _PRUNE_DIRS]
        yield dirpath, dirnames, filenames


_MAX_READ_BYTES = 16 * 1024 * 1024  # cap text reads (source files and manifests) — DoS guard
# AST parsing materialises the whole syntax tree in memory (~150x the source for dense code), so a
# 16 MB .py could cost gigabytes of RSS. Above this size we skip the AST pass for that file and let
# the regex pass cover ALL rules on it (scan_crypto stops excluding the AST-owned rules) — no
# coverage gap, bounded memory. Real source files are far below 1 MB.
_AST_MAX_BYTES = 1024 * 1024


def _read_text_capped(path: str) -> str | None:
    """Read a regular file's text, TOCTOU-safe and hard-capped at `_MAX_READ_BYTES`.

    Open ONCE and check the OPEN fd (fstat), not the path, so the thing we read is the thing we
    checked — a hostile tree can't swap the path to a FIFO/symlink/huge file between check and read.
    O_NOFOLLOW skips a symlinked final component (never follow off-scope as root); O_NONBLOCK means a
    FIFO swapped in can't block us; and we read in bounded chunks so a file grown after the size
    check still can't blow memory (CWE-367 / CWE-400)."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_READ_BYTES:
            return None  # not a regular file, or already over the cap
        chunks: list[bytes] = []
        total = 0
        while total <= _MAX_READ_BYTES:
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                break
            # A NUL byte means binary (video, image, .docx, compiled object). Such files only ever
            # produce FALSE-POSITIVE crypto matches from random byte noise — skip them, which also
            # avoids reading/scanning multi-MB blobs (a large, real speedup on app repos).
            if total == 0 and b"\x00" in chunk:
                return None
            chunks.append(chunk)
            total += len(chunk)
        if total > _MAX_READ_BYTES:
            return None  # grew past the cap during the read — refuse rather than over-allocate
        return b"".join(chunks).decode("utf-8", errors="ignore")
    except OSError:
        return None
    finally:
        os.close(fd)


def _sha256(path: str, max_bytes: int | None = None) -> str | None:
    """SHA-256 of a regular file, TOCTOU-safe like `_read_text_capped`: open ONCE with O_NOFOLLOW
    (a symlink swapped in after the caller's lstat is not followed off-scope) and O_NONBLOCK (a FIFO
    swapped in can't hang the scan), then check the OPEN fd is a regular file. `max_bytes` bounds the
    read even if the file grows after the caller's size check; exceeding it returns None (CWE-367)."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                return h.hexdigest()
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                return None
            h.update(chunk)
    except OSError:
        return None
    finally:
        os.close(fd)


def _load_json_capped(path: str) -> dict | None:
    """Parse a size-capped JSON file. Return None when the file is unreadable or is not a JSON object."""
    text = _read_text_capped(path)
    if text is None:
        return None
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):  # deeply-nested JSON raises RecursionError, not ValueError
        return None
    return data if isinstance(data, dict) else None


# Compressed archives whose contents the scanner does NOT extract/examine — crypto inside them is a
# silent false negative, so `asc attest` / pq-scan disclose their presence rather than implying a
# clean tree was fully covered.
_ARCHIVE_EXTS = (".whl", ".jar", ".war", ".ear", ".egg", ".zip", ".tar", ".tgz", ".tar.gz",
                 ".tar.bz2", ".tar.xz", ".gem", ".nupkg", ".apk", ".aar", ".7z", ".rar")
_MAX_DIGEST_FILES = 200_000  # bound the per-attest hashing work (DoS guard on a pathological tree)


def is_archive(name: str) -> bool:
    low = name.lower()
    return any(low.endswith(e) for e in _ARCHIVE_EXTS)


def count_archives(roots: list[str]) -> int:
    """How many archive files are present in scope (their contents are NOT scanned)."""
    n = 0
    for root in roots:
        rp = Path(root)
        if rp.is_file():
            n += int(is_archive(rp.name))
            continue
        if not rp.is_dir():
            continue
        for dirpath, dirnames, filenames in _walk_bounded(rp, _CRYPTO_MAX_DEPTH):
            _crypto_prune(dirpath, dirnames)
            n += sum(1 for fn in filenames if is_archive(fn))
            if n > _MAX_DIGEST_FILES:
                return n
    return n


def scope_digest(root: str, skip: frozenset[str] = frozenset()) -> tuple[int, str, bool]:
    """(file_count, sha256, truncated) over the regular files under root, to bind an attestation to
    a specific tree state. Sorted + size-capped + lstat (no symlink follow); skips vendor/VCS. The
    file count is bounded by `_MAX_DIGEST_FILES` (DoS guard); `truncated` is True if that bound hit.
    `skip` holds resolved paths to leave out (the tool's own reports and their signatures), so two
    runs on an unchanged tree give one digest."""
    rp = Path(root)
    entries: list[tuple[str, str]] = []
    truncated = False
    if rp.is_file():
        d = _sha256(str(rp.resolve()), _MAX_READ_BYTES)  # an operator-given file root may be a symlink
        if d:
            entries.append((rp.name, d))
    elif rp.is_dir():
        for dirpath, dirnames, filenames in _walk_bounded(rp, _CRYPTO_MAX_DEPTH):
            _crypto_prune(dirpath, dirnames)
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                if full in skip:
                    continue
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_READ_BYTES:
                    continue
                d = _sha256(full, _MAX_READ_BYTES)
                if d:
                    entries.append((os.path.relpath(full, str(rp)), d))
                if len(entries) >= _MAX_DIGEST_FILES:
                    truncated = True
                    break
            if truncated:
                break
    entries.sort()
    agg = hashlib.sha256()
    for rel, d in entries:
        agg.update(rel.encode("utf-8", "ignore") + b"\0" + d.encode() + b"\n")
    return (len(entries), agg.hexdigest(), truncated)


def _classify_public_key(pubkey) -> tuple[str, str] | None:
    """Return (label, status) for a classical public key, else None (no class matches).

    status is "vulnerable" or "undersized". Shor's algorithm breaks every RSA, DSA, DH and EC key,
    so both are quantum-vulnerable findings. "undersized" (RSA/DSA/DH < 2048, EC < 224-bit) adds
    that the key is classically weak as well: worse, never better. It is not the Grover category.
    None does not mean post-quantum: `_post_quantum_key_types` decides that.
    """
    from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa, x448, x25519

    if isinstance(pubkey, rsa.RSAPublicKey):
        return (f"RSA-{pubkey.key_size}", "undersized" if pubkey.key_size < 2048 else "vulnerable")
    if isinstance(pubkey, ec.EllipticCurvePublicKey):
        return (f"EC-{pubkey.curve.name}", "undersized" if pubkey.curve.key_size < 224 else "vulnerable")
    if isinstance(pubkey, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey,
                           x25519.X25519PublicKey, x448.X448PublicKey)):
        return (type(pubkey).__name__.replace("PublicKey", ""), "vulnerable")
    if isinstance(pubkey, dsa.DSAPublicKey):
        return (f"DSA-{pubkey.key_size}", "undersized" if pubkey.key_size < 2048 else "vulnerable")
    if isinstance(pubkey, dh.DHPublicKey):
        return (f"DH-{pubkey.key_size}", "undersized" if pubkey.key_size < 2048 else "vulnerable")
    return None


def _post_quantum_key_types() -> tuple[type, ...]:
    """The public-key classes of cryptography that are post-quantum (ML-DSA, ML-KEM). A version
    before 47 has none, and then no parsed key counts as post-quantum."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
    except ImportError:
        return ()
    return (mldsa.MLDSA44PublicKey, mldsa.MLDSA65PublicKey, mldsa.MLDSA87PublicKey,
            mlkem.MLKEM768PublicKey, mlkem.MLKEM1024PublicKey)


_PQ_STANDARD = {"ML-DSA": "FIPS 204", "ML-KEM": "FIPS 203"}


def _post_quantum_label(pubkey) -> str:
    """`MLDSA65PublicKey` -> `ML-DSA-65`, `MLKEM768PublicKey` -> `ML-KEM-768`."""
    m = re.match(r"ML(DSA|KEM)(\d+)PublicKey$", type(pubkey).__name__)
    return f"ML-{m.group(1)}-{m.group(2)}" if m else type(pubkey).__name__


def _sig_alg_classical(cert) -> str:
    """The cert's SIGNATURE algorithm (who signed it) if it's classical (RSA/ECDSA/DSA), else ''."""
    try:
        name = cert.signature_algorithm_oid._name or ""
    except Exception:
        return ""
    low = name.lower()
    if any(t in low for t in ("ml-dsa", "mldsa", "slh-dsa", "slhdsa")):
        return ""  # post-quantum (FIPS 204/205): the name contains "dsa" but it is NOT classical
    return name if any(t in low for t in ("rsa", "ecdsa", "dsa")) else ""


def _cert_extra(cert) -> str:
    """Suffix noting the cert's classical signature algorithm, and an expiry past the migration
    deadline. A long-lived key is a forgery risk while it is trusted: not harvest-now-decrypt-later,
    which is the attack on recorded encrypted data."""
    parts: list[str] = []
    sig = _sig_alg_classical(cert)
    if sig:
        parts.append(f"signed with {sig}")
    try:
        na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after  # 42+ vs older API
        if na.date() >= _PQ_HORIZON:
            parts.append(f"valid past {_PQ_HORIZON.year}: still trusted after the migration deadline")
    except Exception:
        pass
    return ("; " + "; ".join(parts)) if parts else ""


_MAX_DN = 1024


def _utc_text(dt) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _key_label(pubkey) -> str:
    cls = _classify_public_key(pubkey)
    if cls is not None:
        return cls[0]
    if isinstance(pubkey, _post_quantum_key_types()):
        return _post_quantum_label(pubkey)
    return type(pubkey).__name__


def certificate_record(cert) -> dict | None:
    """The inventory record of one X.509 certificate, or None when a field does not read. The text
    comes from the scanned tree: a writer cleans it (report._clean) before it prints it."""
    try:
        from cryptography.hazmat.primitives import hashes

        before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
        after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
        oid = cert.signature_algorithm_oid
        sig = oid._name if oid._name and oid._name != "Unknown OID" else oid.dotted_string
        return {
            "subject": cert.subject.rfc4514_string()[:_MAX_DN],
            "issuer": cert.issuer.rfc4514_string()[:_MAX_DN],
            "serial": format(cert.serial_number, "x"),
            "not_before": _utc_text(before),
            "not_after": _utc_text(after),
            "key": _key_label(cert.public_key()),
            "signature_algorithm": sig,
            "self_signed": cert.subject == cert.issuer,
            "sha256": "sha256:" + cert.fingerprint(hashes.SHA256()).hex(),
        }
    except Exception:
        return None


def _finding_for_key(pubkey, cert, kind: str, full: str, target: str) -> Finding | None:
    found = _finding_for_key_only(pubkey, cert, kind, full, target)
    if found is not None and cert is not None:
        found = dataclasses.replace(found, certificate=certificate_record(cert))
    return found


def _finding_for_key_only(pubkey, cert, kind: str, full: str, target: str) -> Finding | None:
    extra = _cert_extra(cert) if cert is not None else ""
    cls = _classify_public_key(pubkey)
    if cls is None:
        # subject key is PQ/unrecognized — but a classical SIGNATURE on the cert is still a finding
        if cert is not None and _sig_alg_classical(cert):
            return Finding(target, "quantum-vulnerable",
                           f"{kind} with PQ/unknown subject key but {extra.lstrip('; ')}", location=full)
        if isinstance(pubkey, _post_quantum_key_types()):
            # migration progress: counted in the inventory, the CBOM and the share; never blocks
            label = _post_quantum_label(pubkey)
            return Finding(target, "quantum-safe", f"{kind} {label} — post-quantum ({_PQ_STANDARD[label[:6]]}); "
                           "migration-ready", location=full)
        # fail closed: a key that parses but that no class matches is not known to be post-quantum
        return Finding(target, "quantum-vulnerable",
                       f"{kind} of an unknown key type ({type(pubkey).__name__}) — inspect manually{extra}",
                       location=full, confidence="low")
    label, status = cls
    note = "Shor-breakable; migrate to ML-DSA / ML-KEM"
    if status == "undersized":
        note = "Shor-breakable, and undersized: classically weak now; replace it first, with ML-DSA / ML-KEM"
    return Finding(target, "quantum-vulnerable", f"{kind} {label} — {note}{extra}", location=full)


def _analyze_pkcs12(raw: bytes, full: str, have_crypto: bool, target: str) -> Finding | None:
    """PKCS#12 (.p12/.pfx) is binary — try to load (unencrypted), else flag as opaque key material."""
    if have_crypto:
        try:
            from cryptography.hazmat.primitives.serialization import pkcs12

            key, cert, _addl = pkcs12.load_key_and_certificates(raw, None)
            if cert is not None:
                return _finding_for_key(cert.public_key(), cert, "PKCS#12 certificate", full, target)
            if key is not None:
                return _finding_for_key(key.public_key(), None, "PKCS#12 private key", full, target)
        except Exception:
            pass  # encrypted (password-protected) or malformed
    return Finding(target, "quantum-vulnerable",
                   "PKCS#12 keystore — opaque/encrypted; classical key material likely, inspect manually",
                   location=full, confidence="low")


# OpenPGP public-key algorithm ids (RFC 9580, section 9.1). All of these are Shor-breakable.
_PGP_ALGORITHMS = {1: "RSA", 2: "RSA", 3: "RSA", 16: "ElGamal", 17: "DSA", 18: "ECDH", 19: "ECDSA",
                   22: "EdDSA", 25: "X25519", 26: "X448", 27: "Ed25519", 28: "Ed448"}
_PGP_KEY_TAGS = {6: "public key", 14: "public key", 5: "secret key", 7: "secret key"}
_PGP_ARMOR = re.compile(rb"-----BEGIN PGP (?:PUBLIC|PRIVATE) KEY BLOCK-----(.*?)-----END PGP", re.DOTALL)


def _pgp_first_packet(data: bytes) -> tuple[int, bytes] | None:
    """(tag, body) of the first OpenPGP packet, or None when the header is not readable."""
    if len(data) < 2 or not data[0] & 0x80:
        return None
    if data[0] & 0x40:                                   # new format
        tag, first = data[0] & 0x3F, data[1]
        if first < 192:
            start, length = 2, first
        elif first < 224 and len(data) >= 3:
            start, length = 3, ((first - 192) << 8) + data[2] + 192
        elif first == 255 and len(data) >= 6:
            start, length = 6, int.from_bytes(data[2:6], "big")
        else:
            return None                                  # partial body length: not a key packet
    else:                                                # old format
        tag, length_type = (data[0] >> 2) & 0x0F, data[0] & 0x03
        if length_type == 3:
            return None                                  # indeterminate length
        size = (1, 2, 4)[length_type]
        if len(data) < 1 + size:
            return None
        start, length = 1 + size, int.from_bytes(data[1:1 + size], "big")
    return tag, data[start:start + length]


def _pgp_key_algorithm(body: bytes) -> tuple[int, int] | None:
    """(algorithm id, RSA modulus bits or 0) from a key packet body, or None when not readable."""
    if not body:
        return None
    version = body[0]
    offset = {3: 7, 4: 5, 5: 5, 6: 5}.get(version)       # v3: version, created(4), validity(2)
    if offset is None or len(body) <= offset:
        return None
    algo = body[offset]
    after = offset + (5 if version in (5, 6) else 1)     # v5/v6: a 4-byte key material length follows
    bits = int.from_bytes(body[after:after + 2], "big") if algo in (1, 2, 3) and len(body) >= after + 2 else 0
    return algo, bits


def _analyze_pgp(raw: bytes, full: str, target: str) -> Finding | None:
    """An OpenPGP key file (.asc/.gpg/.pgp): decode the first packet and name the algorithm. A key
    block that cannot be decoded is still key material: reported at LOW confidence, never dropped."""
    armored = _PGP_ARMOR.search(raw)
    if armored:
        # armor body: optional `Key: value` headers, a blank line, base64, then a `=CRC` line
        lines = armored.group(1).replace(b"\r", b"").split(b"\n")
        try:
            blank = lines.index(b"", 1)
        except ValueError:
            blank = 0
        b64 = b"".join(ln.strip() for ln in lines[blank + 1:] if ln.strip() and not ln.startswith(b"="))
        try:
            data = base64.b64decode(b64, validate=True)
        except (ValueError, binascii.Error):
            data = b""
    elif raw[:1] and raw[0] & 0x80 and not raw.lstrip().startswith(b"-----"):
        data = raw                                       # binary OpenPGP data
    else:
        return None                                      # not OpenPGP at all (a text file named .asc)
    packet = _pgp_first_packet(data)
    kind = _PGP_KEY_TAGS.get(packet[0]) if packet else None
    algo = _pgp_key_algorithm(packet[1]) if packet and kind else None
    name = _PGP_ALGORITHMS.get(algo[0]) if algo else None
    if kind is None or algo is None or name is None:
        if not armored and (packet is None or kind is None):
            return None                                  # binary data that is not a key packet
        return Finding(target, "quantum-vulnerable",
                       "PGP key material (algorithm not readable — inspect with `gpg --show-keys`)",
                       location=full, confidence="low")
    size = f"-{algo[1]}" if algo[1] else ""
    return Finding(target, "quantum-vulnerable",
                   f"PGP {kind} {name}{size} — Shor-breakable; plan post-quantum OpenPGP keys",
                   location=full)


def _analyze_pkcs7(raw: bytes, full: str, have_crypto: bool, target: str) -> list[Finding]:
    """PKCS#7 / CMS files (.p7s/.p7m/.p7b/.p7c): read the certificates and classify each key. A file
    that does not parse (encrypted content, a detached signature without certificates, no [certs]
    extra) is opaque key material — reported at low confidence, like an encrypted PKCS#12."""
    if have_crypto:
        try:
            from cryptography.hazmat.primitives.serialization import pkcs7

            loader = pkcs7.load_pem_pkcs7_certificates if b"-----BEGIN" in raw[:64] \
                else pkcs7.load_der_pkcs7_certificates
            found: list[Finding] = []
            for c in loader(raw)[:_MAX_PKCS7_CERTS]:
                f = _finding_for_key(c.public_key(), c, "PKCS#7 certificate", full, target)
                if f is not None:
                    found.append(f)
            if found:
                return found
        except Exception:
            pass  # malformed, or a structure the loader does not take
    return [Finding(target, "quantum-vulnerable",
                    "PKCS#7/CMS file — opaque; classical certificates likely, inspect with `openssl pkcs7`",
                    location=full, confidence="low")]


_UNPARSED_PRIVATE_KEY = ("private key (PEM block found, not parsed — encrypted, split or malformed; type unknown, "
                         "treat as classical)")


def _analyze_cert(raw: bytes, full: str, have_crypto: bool, target: str) -> Finding | None:
    if have_crypto:
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import serialization

            for cert_loader in (x509.load_pem_x509_certificate, x509.load_der_x509_certificate):
                try:
                    cert = cert_loader(raw)
                    return _finding_for_key(cert.public_key(), cert, "X.509 certificate", full, target)
                except Exception:
                    continue
            for key_loader in (serialization.load_pem_private_key,
                               serialization.load_der_private_key,
                               serialization.load_ssh_private_key):
                try:
                    pubkey = key_loader(raw, password=None).public_key()
                    return _finding_for_key(pubkey, None, "private key", full, target)
                except Exception:
                    continue
            # a pinned public key (SPKI or PKCS#1 RSA) and a certificate request name their key too
            for pub_loader in (serialization.load_pem_public_key, serialization.load_der_public_key):
                try:
                    return _finding_for_key(pub_loader(raw), None, "public key", full, target)
                except Exception:
                    continue
            for csr_loader in (x509.load_pem_x509_csr, x509.load_der_x509_csr):
                try:
                    return _finding_for_key(csr_loader(raw).public_key(), None, "certificate request", full,
                                            target)
                except Exception:
                    continue
        except Exception:
            pass  # any parse/classify error → fall through to header detection
    # header-only fallback: either the [certs] extra is absent, OR it's present but the bytes didn't
    # parse (truncated/malformed). Word the hint and confidence to match which case we're in.
    head = raw[:4096].decode("latin-1", "ignore")
    if "-----BEGIN ENCRYPTED PRIVATE KEY-----" in head:
        # PKCS#8 with a passphrase: the header names no algorithm, and the body cannot parse. The use
        # is certain and only the type is unknown: the same result as for this block in a text file.
        return Finding(target, "quantum-vulnerable", _UNPARSED_PRIVATE_KEY, location=full, confidence="high")
    m = re.search(r"BEGIN (RSA |EC |DSA |OPENSSH |PGP |)?(PRIVATE KEY|CERTIFICATE|PUBLIC KEY|PRIVATE KEY BLOCK)",
                  head)
    if m:
        alg = (m.group(1) or "").strip() or "unread"   # the header names no algorithm: do not guess one
        if have_crypto:  # parsing failed despite the extra → uncertain, lower confidence
            hint, conf = "unparsed/malformed — inspect manually", "low"
        else:
            hint, conf = "install the [certs] extra for key-size detail", "high"
        return Finding(target, "quantum-vulnerable", f"{alg} key/cert material ({hint})",
                       location=full, confidence=conf)
    return None


_MAX_EMBEDDED_KEYS_PER_FILE = 20
# A PEM block is self-delimiting: BEGIN <label> … END <label>. Keys, certificates, certificate
# requests, and public keys: a public key pinned in source code is a key to migrate too.
_EMBEDDED_PEM = re.compile(
    r"-----BEGIN ((?:RSA |EC |DSA |ENCRYPTED |OPENSSH )?PRIVATE KEY|CERTIFICATE|(?:NEW )?CERTIFICATE REQUEST"
    r"|(?:RSA )?PUBLIC KEY)-----(.*?)-----END \1-----",
    re.DOTALL)
# base64 of "-----BEGIN": a PEM block that is base64-encoded AGAIN, under any key name (a Kubernetes
# Secret `tls.key`, a kubeconfig `client-key-data`, an environment variable)
_EMBEDDED_B64 = re.compile(r"LS0tLS1CRUdJTi[A-Za-z0-9+/]{40,}={0,2}")
_B64_WRAP = re.compile(r"(?<=[A-Za-z0-9+/])\r?\n[ \t]*(?=[A-Za-z0-9+/]{4,}={0,2}[ \t]*(?:\r?\n|\Z))")
_EMBEDDED_NOTE = " (embedded in a text file)"


def _embedded_key_finding(pem: bytes, loc: str, have_crypto: bool, target: str) -> Finding | None:
    found = _analyze_cert(pem, loc, have_crypto, target)
    private = b"PRIVATE KEY-----" in pem[:64]
    if found is None or (private and found.confidence == "low"):
        # A PEM private-key block is CERTAIN key material even when its body does not parse (an
        # encrypted key, a key split over string literals). The use is certain and only the type is
        # unknown, so it is high confidence and it fails a gate.
        detail = _UNPARSED_PRIVATE_KEY if private else "certificate material (unparsed — inspect manually)"
        return Finding(target, "quantum-vulnerable", detail + _EMBEDDED_NOTE, location=loc,
                       confidence="high" if private else "low")
    return Finding(target, found.category, found.detail + _EMBEDDED_NOTE, location=loc,
                   confidence=found.confidence, certificate=found.certificate)


def _pem_blocks(text: str) -> list[tuple[int, bytes]]:
    """(position, PEM bytes) of each key or certificate block in `text`, plain or base64-wrapped."""
    blocks: list[tuple[int, bytes]] = []
    for m in _EMBEDDED_PEM.finditer(text):
        # undo the escape of a newline in a string (JSON, .env, .properties) and the indentation of
        # a block (YAML, a heredoc, a triple-quoted string)
        body = m.group(0).replace("\\n", "\n").replace("\\r", "")
        pem_text = "\n".join(ln.strip() for ln in body.splitlines() if ln.strip()) + "\n"
        blocks.append((m.start(), pem_text.encode("ascii", "ignore")))
    # a base64 value can be wrapped over lines (a YAML block scalar, the output of `base64`): join
    # a line break that sits between two runs of base64 characters before the search
    joined = _B64_WRAP.sub("", text)
    seen: set[int] = set()
    for m in _EMBEDDED_B64.finditer(joined):
        try:
            decoded = base64.b64decode(m.group(0), validate=True)
        except (ValueError, binascii.Error):
            continue
        pos = max(text.find(m.group(0)[:40]), 0)       # position in the ORIGINAL text, for the line
        if pos not in seen and _EMBEDDED_PEM.search(decoded.decode("ascii", "ignore")):
            seen.add(pos)
            blocks.append((pos, decoded))
    return sorted(blocks)


def scan_embedded_keys(roots: list[str], target: str = "certs") -> list[Finding]:
    """Private keys and certificates INSIDE another text file: a cloud service-account JSON
    (`"private_key": "-----BEGIN PRIVATE KEY-----\\n…"`), a `.env` file, a string in source code, a
    Terraform heredoc, a Kubernetes Secret or kubeconfig (base64 of the PEM), a CI file with a deploy
    key. The key parser reads key FILES by extension, and the generic header `BEGIN PRIVATE KEY`
    names no algorithm, so without this pass such a key is invisible.

    Each block goes to the same parser as a key file, which states the real type and size. The
    location is `path:line` of the block. A file that the certificate scan reads by its extension is
    left to that scan. Bounded: the usual pruning, depth and read cap, and
    `_MAX_EMBEDDED_KEYS_PER_FILE` blocks for each file."""
    have_crypto = _have_crypto()
    out: list[Finding] = []
    for root in roots:
        rp = Path(root)
        if not rp.is_dir():
            continue
        for dirpath, dirnames, filenames in _walk_bounded(rp, _CRYPTO_MAX_DEPTH):
            _crypto_prune(dirpath, dirnames)
            for fn in sorted(filenames):
                if any(fnmatch.fnmatch(fn.lower(), g) for g in _CERT_GLOBS):
                    continue                              # a key file: the certificate scan reads it
                full = os.path.join(dirpath, fn)
                text = _read_text_capped(full)
                if text is None or ("-----BEGIN" not in text and "LS0tLS1CRUdJTi" not in text):
                    continue
                if _is_rule_definition(fn, text):
                    continue
                out.extend(_embedded_findings(text, full, have_crypto, target))
    return out


def _embedded_findings(text: str, full: str, have_crypto: bool, target: str) -> list[Finding]:
    out: list[Finding] = []
    for pos, pem in _pem_blocks(text)[:_MAX_EMBEDDED_KEYS_PER_FILE]:
        line = text.count("\n", 0, pos) + 1
        found = _embedded_key_finding(pem, f"{full}:{line}", have_crypto, target)
        if found is not None:
            out.append(found)
    return out


def _have_crypto() -> bool:
    try:
        import cryptography  # noqa: F401
    except ImportError:
        return False
    return True


def scan_certificates(roots: list[str], target: str = "certs") -> list[Finding]:
    """Flag quantum-vulnerable certificates/keys (.pem/.crt/.key/...). Read-only, size-capped."""
    have_crypto = _have_crypto()
    out: list[Finding] = []
    for root in roots:
        rp = Path(root)
        if not rp.is_dir():
            continue
        for dirpath, dirnames, filenames in _walk_bounded(rp, _CRYPTO_MAX_DEPTH):
            _crypto_prune(dirpath, dirnames)
            for fn in filenames:
                low = fn.lower()
                if not any(fnmatch.fnmatch(low, g) for g in _CERT_GLOBS):
                    continue
                full = os.path.join(dirpath, fn)
                try:
                    st = os.lstat(full)  # lstat: do not follow symlinks (root scans untrusted trees)
                    if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_CERT_BYTES:
                        continue
                    raw = Path(full).read_bytes()
                except OSError:
                    continue
                out.extend(_cert_file_findings(raw, low, full, have_crypto, target))
    return out


def _cert_file_findings(raw: bytes, low: str, full: str, have_crypto: bool, target: str) -> list[Finding]:
    """The findings of one key or certificate file, by its lower-case name `low`."""
    if any(fnmatch.fnmatch(low, g) for g in _KEYSTORE_GLOBS):
        # JKS/BKS are vendor-specific binary formats — can't parse without keytool; flag as likely.
        finding: Finding | None = Finding(
            target, "quantum-vulnerable",
            "Java keystore (JKS/BKS) — classical key material likely; inspect with keytool",
            location=full, confidence="low")
    elif any(fnmatch.fnmatch(low, g) for g in _PKCS12_GLOBS):
        finding = _analyze_pkcs12(raw, full, have_crypto, target)
    elif any(fnmatch.fnmatch(low, g) for g in _PGP_GLOBS):
        finding = _analyze_pgp(raw, full, target)
    elif any(fnmatch.fnmatch(low, g) for g in _PKCS7_GLOBS):
        return _analyze_pkcs7(raw, full, have_crypto, target)
    else:
        finding = _analyze_cert(raw, full, have_crypto, target)
    return [finding] if finding is not None else []


def certificate_records_at(path: str) -> list[dict]:
    """Every certificate record that a scan derives from the file at `path`: a certificate file, a
    PKCS#7 or PKCS#12 bundle, or PEM blocks inside a text file. The own-report check uses it: a
    record in a report is accepted only when the file gives the same record again."""
    low = os.path.basename(path).lower()
    have_crypto = _have_crypto()
    if any(fnmatch.fnmatch(low, g) for g in _CERT_GLOBS):
        try:
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_CERT_BYTES:
                return []
            raw = Path(path).read_bytes()
        except OSError:
            return []
        found = _cert_file_findings(raw, low, path, have_crypto, "certs")
    else:
        text = _read_text_capped(path) if os.path.isfile(path) and not os.path.islink(path) else None
        found = _embedded_findings(text, path, have_crypto, "certs") if text else []
    return [f.certificate for f in found if f.certificate is not None]


def scan_crypto(pack: Pack, roots: list[str], target: str = "codebase",
                exclude_py_rule_ids: frozenset[str] | None = None) -> list[Finding]:
    """Find quantum-vulnerable cryptography in source.

    Transparently uses the native accelerator (``asclepius_core``, ~16× faster) when it is installed
    and we're NOT in AST mode; otherwise pure Python. The native path is a strict accelerator —
    identical findings — and any fault or any rule its regex engine can't compile degrades to Python,
    so coverage is never reduced. Set ``ASCLEPIUS_NO_NATIVE=1`` to force the pure-Python path.
    """
    if (_native_core is not None and exclude_py_rule_ids is None
            and os.environ.get("ASCLEPIUS_NO_NATIVE") != "1"):
        try:
            spans, unsupported = _scan_crypto_native_spans(pack, roots, target)
            if unsupported:  # run only the rules Rust couldn't compile, in pure Python, and merge
                from dataclasses import replace
                sub = replace(pack, crypto_rules=[r for r in pack.crypto_rules
                                                  if r.id in set(unsupported)])
                spans = spans + _scan_crypto_py_spans(sub, roots, target, None)
            # resolve hybrid overlaps ONCE over both engines' raw spans: a classical match inside a
            # PQ-safe hybrid token is suppressed even when the two rules ran on different engines
            return _resolve_hybrid_overlaps(spans)
        except Exception:  # noqa: BLE001 — any native fault degrades to the trusted Python path
            pass
    return _scan_crypto_py(pack, roots, target, exclude_py_rule_ids)


def _scan_crypto_py(pack: Pack, roots: list[str], target: str = "codebase",
                    exclude_py_rule_ids: frozenset[str] | None = None) -> list[Finding]:
    """Find quantum-vulnerable cryptography in source (readiness, not compromise). Pure Python."""
    return _resolve_hybrid_overlaps(_scan_crypto_py_spans(pack, roots, target, exclude_py_rule_ids))


def _needs_line_context(pattern: str) -> bool:
    """True if a pattern's meaning depends on LINE boundaries: anchors (^ $ \\A \\Z \\z) or lookaround.

    Rules match per line, but the whole-file prefilter sees the file as one string — where `^`/`$`
    are start/end of FILE, and a lookaround can see the next line — so it could reject a file that
    has a genuine per-line match (a silent false negative). Such rules skip the whole-file prefilter
    and are matched line by line only. Over-inclusive on purpose (`[^x]` also trips it): that costs
    only a skipped optimisation, never a finding. The native accelerator applies the same test."""
    return any(tok in pattern for tok in ("^", "$", "\\A", "\\Z", "\\z", "(?=", "(?!", "(?<=", "(?<!"))


def _scan_crypto_py_spans(pack: Pack, roots: list[str], target: str = "codebase",
                          exclude_py_rule_ids: frozenset[str] | None = None) -> list[tuple[Finding, int, int]]:
    """Raw (finding, match_start, match_end) records from the pure-Python crypto scan.

    exclude_py_rule_ids: for *.py files, skip these rule ids (the AST scanner owns them in --ast
    mode). Other rules STILL run on Python, so --ast stays additive — it upgrades the 6 semantic
    rules to high-confidence AST without dropping regex-only coverage (JWK/SSH/weak-symmetric/PQ-safe).
    """
    compiled = []
    for rule in pack.crypto_rules:
        if any(_is_risky_regex(p) for p in rule.patterns):
            continue  # skip a ReDoS-prone (untrusted) pattern rather than risk a hang
        try:
            rx = re.compile("|".join(f"(?:{p})" for p in rule.patterns), re.IGNORECASE)
        except re.error:
            continue  # skip a malformed rule rather than crash
        compiled.append((rule, rx, any(_needs_line_context(p) for p in rule.patterns)))
    if not compiled:
        return []
    line_rules = [rule for rule, _rx, per_line in compiled if per_line]
    # One combined "could ANY rule match this file?" regex. Most source files contain no crypto at
    # all, so rejecting them in a SINGLE pass — instead of running all N rule regexes — is the dominant
    # speedup. It can only skip files where no pattern appears anywhere, so it never changes which
    # findings are emitted (a strict prefilter, not a heuristic).
    # Built from the rules the prefilter is valid for; line-context rules are checked separately.
    prefilterable = [rx.pattern for _rule, rx, per_line in compiled if not per_line]
    try:
        any_rx = re.compile("|".join(f"(?:{p})" for p in prefilterable), re.IGNORECASE) if prefilterable else None
    except re.error:
        any_rx = None
    records: list[tuple[Finding, int, int]] = []  # (finding, match_start, match_end); span < 0 = file-level
    seen: set[tuple[str, str, int]] = set()
    for root in roots:
        rp = Path(root)
        if not rp.is_dir():
            continue
        base = len(rp.resolve().parts)
        for dirpath, dirnames, filenames in os.walk(rp.resolve(), onerror=lambda _e: None):
            if len(Path(dirpath).parts) - base >= _CRYPTO_MAX_DEPTH:
                dirnames[:] = []
            _crypto_prune(dirpath, dirnames)
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                text = _read_text_capped(full)
                if text is None:
                    continue
                if _is_rule_definition(fn, text):
                    continue  # a pack/schema defining the rules trips them with its own pattern text
                # only cede the AST-owned rules on a .py the AST pass will actually scan; an
                # over-cap .py is skipped by AST, so keep full regex coverage on it (no gap).
                skip_ids = (exclude_py_rule_ids
                            if fn.endswith(".py") and len(text) <= _AST_MAX_BYTES else None)
                if (any_rx is not None and not any_rx.search(text)
                        and not any(_glob_ok(r, fn) for r in line_rules)):
                    continue  # no rule's pattern appears in the file — skip all N rules in one pass
                lines = None  # split the file into lines once, lazily, and reuse across matched rules
                context: list[bool] = []  # per-line docstring / test-module flags (with `lines`)
                for rule, rx, per_line in compiled:
                    if skip_ids and rule.id in skip_ids:
                        continue  # --ast mode: AST owns this rule on Python files
                    if not _glob_ok(rule, fn):
                        continue
                    if not per_line and not rx.search(text):  # fast whole-file reject
                        continue
                    cat = _CRYPTO_STATUS_CAT.get(rule.status, "quantum-weakened")
                    detail = rule.name + (f" — {rule.advice}" if rule.advice else "")
                    matched = False
                    if lines is None:
                        lines = _split_lines(text)
                        context = _line_context(fn, lines)
                    cands: list[tuple[bool, int, int, int, str]] = []
                    for lineno, line in enumerate(lines, 1):
                        if len(line) > _MAX_LINE:  # bound per-line regex work
                            continue
                        m = rx.search(line)
                        if m is None:
                            continue
                        matched = True  # set before suppression so a suppressed-only file skips the file-level fallback
                        if _line_is_suppressed(line):
                            continue  # honoured inline opt-out (# pq-allow / nopq)
                        conf = _match_confidence(fn, line, m.start(), m.end(), context[lineno - 1])
                        cands.append((conf != "high", lineno, m.start(), m.end(), conf))
                    # the per-rule/file cap keeps live code FIRST (then file order): docstrings and
                    # comments at the top of a file must not crowd out the real calls below them
                    chosen = sorted(cands)[:_MAX_CRYPTO_HITS_PER_RULE_FILE]
                    for _low, lineno, start, end, conf in sorted(chosen, key=lambda c: c[1]):
                        key = (rule.id, full, lineno)
                        if key not in seen:  # already reported via an overlapping root
                            seen.add(key)
                            records.append((Finding(target, cat, detail, location=f"{full}:{lineno}",
                                                    confidence=conf, role=rule.role), start, end))
                    if per_line and not matched:
                        # no prefilter ran, so "matched only on over-long lines" must be established
                        matched = not any(len(ln) > _MAX_LINE and rx.search(ln) for ln in lines)
                    if not matched:  # whole-file matched but only on over-long lines -> file-level
                        key = (rule.id, full, 0)
                        if key not in seen:
                            seen.add(key)
                            # over-long lines are minified/generated code: a mention, not a worklist item
                            records.append((Finding(target, cat, detail, location=full, confidence="low",
                                                    role=rule.role), -1, -1))
    return records


def _glob_ok(rule: CryptoRule, fn: str) -> bool:
    return not rule.file_globs or any(fnmatch.fnmatch(fn, g) for g in rule.file_globs)


def _resolve_hybrid_overlaps(records: list[tuple[Finding, int, int]]) -> list[Finding]:
    """Drop a classical/weakened finding only when its matched span is CONTAINED within a
    quantum-safe match at the same location — i.e. it's the classical substring of a hybrid
    PQC token (e.g. X25519 inside X25519MLKEM768). A classical usage that merely shares a line
    with a PQC mention (e.g. in a comment) has a non-overlapping span and is still reported.
    """
    safe_spans: dict[str, list[tuple[int, int]]] = {}
    for f, s, e in records:
        if f.category == "quantum-safe" and s >= 0:
            safe_spans.setdefault(f.location, []).append((s, e))
    out: list[Finding] = []
    for f, s, e in records:
        if (f.category != "quantum-safe" and s >= 0
                and any(ss <= s and e <= ee for ss, ee in safe_spans.get(f.location, []))):
            continue
        out.append(f)
    return out


# ---------------------------------------------------------------------------
# Optional native accelerator (asclepius_core, Rust/PyO3). NOT a dependency: when the wheel is
# absent (the default), everything runs in pure Python — the air-gapped `.pyz` is unchanged. When it
# IS present, `scan_crypto_native` does the hot path (parallel walk + linear-time regex) and the SAME
# Python post-processing (`_resolve_hybrid_overlaps`) runs on its records, so results are identical.
# ---------------------------------------------------------------------------
try:
    import asclepius_core as _native_core
except Exception:  # noqa: BLE001 — any import failure just means "no accelerator; use Python"
    _native_core = None


# The Rust matcher implements exactly two glob shapes — an exact filename and `*suffix` — because
# those are the only forms the shipped rules use. Any other fnmatch glob (`?`, `[...]`, a `*` that
# isn't the first character, more than one `*`) is routed to the Python engine for that rule.
_NATIVE_GLOB_OK = re.compile(r"\*?[^*?\[\]]*")


def native_available() -> bool:
    return _native_core is not None


def scan_crypto_native(pack: Pack, roots: list[str], target: str = "codebase") -> tuple[list[Finding], list[str]]:
    """Native equivalent of the non-AST `scan_crypto`. Returns (findings, unsupported_rule_ids) —
    `unsupported` are rules whose pattern the Rust `regex` engine couldn't compile (PCRE-only
    features); the caller runs just those in pure Python so coverage is never silently reduced."""
    spans, unsupported = _scan_crypto_native_spans(pack, roots, target)
    return _resolve_hybrid_overlaps(spans), unsupported


def _scan_crypto_native_spans(pack: Pack, roots: list[str],
                              target: str = "codebase") -> tuple[list[tuple[Finding, int, int]], list[str]]:
    """Raw (finding, match_start, match_end) records from the native accelerator + unsupported rule ids."""
    if _native_core is None:
        raise RuntimeError("asclepius_core native accelerator is not installed")
    rules = []
    py_only: list[str] = []
    for rule in pack.crypto_rules:
        if any(_is_risky_regex(p) for p in rule.patterns):
            continue  # same ReDoS guard as the Python path
        if not all(_NATIVE_GLOB_OK.fullmatch(g) for g in rule.file_globs):
            py_only.append(rule.id)  # a glob the Rust matcher can't express: Python runs this rule
            continue
        pattern = "|".join(f"(?:{p})" for p in rule.patterns)
        category = _CRYPTO_STATUS_CAT.get(rule.status, "quantum-weakened")
        detail = rule.name + (f" — {rule.advice}" if rule.advice else "")
        rules.append((rule.id, category, detail, pattern, list(rule.file_globs)))
    # resolve roots so native locations match the pure-Python path (which walks rp.resolve())
    resolved = [str(Path(r).resolve()) for r in roots if Path(r).is_dir()]
    # pass the thresholds (not hardcoded in Rust) so they stay in lockstep with the Python path and
    # honour monkeypatching in tests.
    records, unsupported = _native_core.scan(
        resolved, rules, sorted(_CRYPTO_SKIP_DIRS), _CRYPTO_MAX_DEPTH,
        _MAX_LINE, _MAX_CRYPTO_HITS_PER_RULE_FILE, _MAX_READ_BYTES)
    unsupported = list(unsupported) + py_only
    # the Python path dedups on (rule, file, line) ACROSS roots, so a file under two overlapping
    # roots is reported once; the native walk visits each root independently — dedup the same way.
    seen: set[tuple[str, str]] = set()
    spans: list[tuple[Finding, int, int]] = []
    roles = {rule.id: rule.role for rule in pack.crypto_rules}
    for (rid, cat, detail, loc, start, end, conf) in records:
        if (rid, loc) in seen:
            continue
        seen.add((rid, loc))
        spans.append((Finding(target, cat, detail, location=loc, confidence=conf, role=roles.get(rid, "")),
                      start, end))
    # the parallel walk yields records in nondeterministic order; sort for a stable, reproducible scan
    spans.sort(key=lambda t: (t[0].location, t[0].category, t[0].detail, t[1], t[2]))
    return spans, unsupported


def resolve_cert_overlaps(crypto: list[Finding], certs: list[Finding]) -> list[Finding]:
    """When the certificate parser has authoritatively classified a key file (with the real key
    size/curve), drop the redundant source-regex hit on that SAME file — e.g. an EC `.key` matched
    both by `_classify_public_key` (EC-secp256r1) and by the `BEGIN EC PRIVATE KEY` source pattern.
    The parsed finding is strictly more informative, so we keep it and the certs list, and return
    only the crypto findings whose file the parser did not already cover.

    Match against the ACTUAL cert paths (anchored), not a blind `rsplit(':')`: a source location is
    `path:line`, but a path may itself legally contain `:<digits>` (a file literally named `foo:5`),
    so we only strip a `:<digits>` suffix when the remaining prefix is a real cert path."""
    cert_files = {f.location for f in certs}

    def covered(loc: str) -> bool:
        if loc in cert_files:
            return True
        i = loc.rfind(":")
        return i != -1 and loc[i + 1:].isdigit() and loc[:i] in cert_files

    kept = [f for f in crypto if not covered(f.location)]
    return kept + certs


# ---------------------------------------------------------------------------
# Semantic (AST) crypto detection for Python — opt-in --ast, high confidence
# ---------------------------------------------------------------------------
# Unlike the regex pass, AST only sees *code* (never comments, strings, or doc examples) and
# resolves import aliases, so `from ... import rsa as r; r.generate_private_key()` is caught and
# a commented-out call is not. Python-only on purpose: AST is inherently per-language, so this is
# a precision booster for the most common pq-scan target, not a replacement for the data-driven
# regex packs that give cross-language reach.
# Rules the AST scanner implements semantically — in --ast mode these are skipped by the regex
# pass on *.py (and re-found by AST at high confidence). Everything else still runs via regex.
AST_RULE_IDS = frozenset({"rsa", "rsa-signature", "ecc", "ecdsa", "curve25519", "eddsa", "dsa", "diffie-hellman",
                          "legacy-hash"})
_AST_EDDSA = ("ed25519", "ed448", "nacl.signing")
_AST_CURVE25519 = ("x25519", "x448", "curve25519", "nacl.public")


def _ast_rule_for(fqn: str) -> str | None:
    f = fqn.lower()
    if any(t in f for t in _AST_EDDSA):
        return "eddsa"
    if any(t in f for t in _AST_CURVE25519):
        return "curve25519"
    if "pkcs1_15" in f:
        return "rsa-signature"
    if "ecdsa" in f:
        return "ecdsa"
    if "hashlib.md5" in f or "hashlib.sha1" in f:
        return "legacy-hash"
    if re.search(r"(^|\.)rsa(\.|$)", f) or "rsaprivatekey" in f or "rsapublickey" in f:
        return "rsa"
    if re.search(r"(^|\.)ec(\.|$)", f) or "ellipticcurve" in f:
        return "ecc"
    if re.search(r"(^|\.)dsa(\.|$)", f) or "dsaprivatekey" in f:
        return "dsa"
    if re.search(r"(^|\.)dh(\.|$)", f) or "dhparameters" in f or "diffiehellman" in f:
        return "diffie-hellman"
    return None


def _ast_dotted(node: ast.AST, aliases: dict[str, str]) -> str | None:
    """Reconstruct a dotted name from an Attribute/Name chain, resolving the import alias of the
    root. Returns None for anything not rooted in a simple name (e.g. a subscript or call result)."""
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if not isinstance(cur, ast.Name):
        return None
    parts.append(aliases.get(cur.id, cur.id))
    parts.reverse()
    return ".".join(parts)


def _scan_py_ast(text: str, rule_meta: dict[str, tuple[str, str, str, str]], full: str,
                 target: str) -> list[Finding]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        # not valid Python, null bytes, over-long int literal, or pathologically nested input
        # (RecursionError on some runtimes) — skip the file rather than crash the whole scan.
        return []
    lines = text.splitlines()
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                aliases[a.asname or a.name.split(".")[0]] = a.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for a in node.names:
                aliases[a.asname or a.name] = f"{mod}.{a.name}" if mod else a.name
    out: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for node in ast.walk(tree):
        targets: list[ast.AST] = []
        if isinstance(node, ast.Attribute):
            targets.append(node)
        elif isinstance(node, ast.Call):
            targets.append(node.func)
            # hashlib.new("md5") / hashlib.new("sha1")
            fn_dotted = _ast_dotted(node.func, aliases) or ""
            if fn_dotted.lower().endswith("hashlib.new") and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str) \
                        and arg0.value.lower() in ("md5", "sha1"):
                    targets.append(ast.copy_location(ast.Name(id=f"hashlib.{arg0.value}"), node))
        for t in targets:
            fqn = t.id if isinstance(t, ast.Name) and "." in t.id else _ast_dotted(t, aliases)
            if not fqn:
                continue
            rid = _ast_rule_for(fqn)
            if rid is None or rid not in rule_meta:
                continue
            lineno = getattr(node, "lineno", 0)
            if (rid, lineno) in seen:
                continue
            seen.add((rid, lineno))
            if 0 < lineno <= len(lines) and _line_is_suppressed(lines[lineno - 1]):
                continue  # honour inline # pq-allow / nopq on the call's own source line
            name, advice, status, role = rule_meta[rid]
            cat = _CRYPTO_STATUS_CAT.get(status, "quantum-weakened")
            detail = name + (f" — {advice}" if advice else "")
            out.append(Finding(target, cat, detail, location=f"{full}:{lineno}", confidence="high", role=role))
    return out


def scan_crypto_ast(pack: Pack, roots: list[str], target: str = "codebase") -> list[Finding]:
    """AST-based crypto detection for *.py files (opt-in --ast). Comment/string-immune, alias-aware."""
    rule_meta = {r.id: (r.name, r.advice, r.status, r.role) for r in pack.crypto_rules}
    out: list[Finding] = []
    for root in roots:
        rp = Path(root)
        if rp.is_file() and rp.name.endswith(".py"):
            text = _read_text_capped(str(rp))
            if text is not None and len(text) <= _AST_MAX_BYTES and not _is_rule_definition(rp.name, text):
                out += _scan_py_ast(text, rule_meta, str(rp), target)
            continue
        if not rp.is_dir():
            continue
        base = len(rp.resolve().parts)
        for dirpath, dirnames, filenames in os.walk(rp.resolve(), onerror=lambda _e: None):
            if len(Path(dirpath).parts) - base >= _CRYPTO_MAX_DEPTH:
                dirnames[:] = []
            _crypto_prune(dirpath, dirnames)
            for fn in filenames:
                if not fn.endswith(".py"):
                    continue
                full = os.path.join(dirpath, fn)
                text = _read_text_capped(full)
                if text is None or len(text) > _AST_MAX_BYTES or _is_rule_definition(fn, text):
                    continue  # over-cap files are covered by the regex pass instead (bounded RSS)
                out += _scan_py_ast(text, rule_meta, full, target)
    return out


_REQ_NAME = re.compile(r"^([A-Za-z0-9._-]+)")   # leading distribution name on a requirements line
_REQ_GLOBS = ("requirements*.txt", "*-requirements.txt", "requirements*.in")  # matched case-insensitively
_MAX_MANIFEST_NAMES = 5000                       # bound dep names parsed per manifest
_MAX_DEP_FINDINGS = 10_000


def _is_requirements_file(fn: str) -> bool:
    low = fn.lower()  # fnmatch is case-sensitive on Linux — normalise so Requirements.txt matches
    return any(fnmatch.fnmatch(low, g) for g in _REQ_GLOBS)


def _requirements_names(path: str) -> list[str]:
    text = _read_text_capped(path)
    if text is None:
        return []
    names: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#-":          # skip blanks, comments, and -r/-e/--flag lines
            continue
        m = _REQ_NAME.match(line)
        if m:
            names.append(m.group(1))
        if len(names) >= _MAX_MANIFEST_NAMES:
            break
    return names


def _npm_manifest_names(path: str) -> list[str]:
    data = _load_json_capped(path)
    if not isinstance(data, dict):
        return []
    names: list[str] = []
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        section = data.get(key)
        if isinstance(section, dict):
            names.extend(str(k) for k in section)
        if len(names) >= _MAX_MANIFEST_NAMES:
            break
    return names[:_MAX_MANIFEST_NAMES]


# --- additional manifest formats ------------------------------------------------------------
# Recall here is deliberately liberal: every extractor just yields candidate dependency *names*,
# which are then matched against the pack's curated `crypto_dependencies` allow-list — so an
# over-broad grab can't false-positive, it can only fail to match. That lets these parsers be
# simple/regexy without a TOML/XML library (keeps the Python 3.9 floor and the zero-dep promise).
_TOML_KEY = re.compile(r'^\s*(?:"([^"]+)"|([A-Za-z0-9][A-Za-z0-9._-]*))\s*=')
_QUOTED = re.compile(r"""["']([^"']+)["']""")
_GRADLE_COORD = re.compile(r"""['"]([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+)(?::[^'"]*)?['"]""")
_POM_ARTIFACT = re.compile(r"<artifactId>\s*([^<\s]+)\s*</artifactId>")
_GEM = re.compile(r"""(?m)^\s*gem\s+['"]([A-Za-z0-9_.\-]+)['"]""")
_PKGREF = re.compile(r'<PackageReference\s+Include="([^"]+)"', re.IGNORECASE)


def _toml_key(line: str) -> str:
    m = _TOML_KEY.match(line)
    return (m.group(1) or m.group(2)) if m else ""


def _capped(names: list[str]) -> list[str]:
    return names[:_MAX_MANIFEST_NAMES]


def _capped_finditer(rx: re.Pattern, text: str, group: int = 1) -> list[str]:
    """Like rx.findall(...)[:cap] but stops at the cap during iteration, so a 16 MB file of pure
    matches can't build a multi-hundred-thousand-element transient list before we slice it."""
    out: list[str] = []
    for m in rx.finditer(text):
        out.append(m.group(group))
        if len(out) >= _MAX_MANIFEST_NAMES:
            break
    return out


def _pyproject_names(path: str) -> list[str]:
    """PEP 621 (`[project]` dependencies/optional-dependencies), Poetry/PDM tables, build-system."""
    text = _read_text_capped(path)
    if text is None:
        return []
    names: list[str] = []
    section, in_array = "", False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and "]" in line:
            section = line[1:line.index("]")].strip().strip('"').lower()
            in_array = False
            continue
        key = _toml_key(line)
        opt_deps = "optional-dependencies" in section
        is_dep_section = (section == "project" or opt_deps or section == "build-system"
                          or section.endswith("dependencies"))
        if not is_dep_section:
            continue
        if not in_array and "[" in line and "=" in line and (
                opt_deps or key in ("dependencies", "requires") or key.endswith("dependencies")):
            in_array = True
        if in_array:
            for q in _QUOTED.findall(line):
                m = _REQ_NAME.match(q.strip())
                if m:
                    names.append(m.group(1))
            if "]" in line:
                in_array = False
        elif section.endswith("dependencies") and key and key.lower() != "python":
            names.append(key)  # Poetry/PDM table form: `name = "^1.2"`
        if len(names) >= _MAX_MANIFEST_NAMES:
            break
    return _capped(names)


def _pipfile_names(path: str) -> list[str]:
    text = _read_text_capped(path)
    if text is None:
        return []
    names, section = [], ""
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("[") and "]" in line:
            section = line[1:line.index("]")].strip().lower()
            continue
        if section in ("packages", "dev-packages"):
            key = _toml_key(line)
            if key:
                names.append(key)
        if len(names) >= _MAX_MANIFEST_NAMES:
            break
    return _capped(names)


def _setupcfg_names(path: str) -> list[str]:
    text = _read_text_capped(path)
    if text is None:
        return []
    names, section, in_reqs = [], "", False
    for raw in text.splitlines():
        if raw.startswith("[") and "]" in raw:
            section = raw[1:raw.index("]")].strip().lower()
            in_reqs = False
            continue
        stripped = raw.strip()
        if not stripped or stripped[0] in "#;":
            continue
        if not section.startswith("options"):
            continue
        starts_reqs = stripped.startswith(("install_requires", "setup_requires"))
        if starts_reqs or section == "options.extras_require":
            in_reqs = True
            after = stripped.split("=", 1)[1] if "=" in stripped else ""
            for tok in re.split(r"[,\s]+", after):
                m = _REQ_NAME.match(tok)
                if m:
                    names.append(m.group(1))
        elif in_reqs and raw[:1] in (" ", "\t"):
            m = _REQ_NAME.match(stripped)
            if m:
                names.append(m.group(1))
        elif in_reqs:
            in_reqs = False
        if len(names) >= _MAX_MANIFEST_NAMES:
            break
    return _capped(names)


def _cargo_names(path: str) -> list[str]:
    text = _read_text_capped(path)
    if text is None:
        return []
    names, section = [], ""
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("[") and "]" in line:
            section = line[1:line.index("]")].strip().strip('"').lower()
            continue
        if section.endswith("dependencies"):  # [dependencies], [dev-dependencies], [target.*.dependencies]
            key = _toml_key(line)
            if key:
                names.append(key)
        if len(names) >= _MAX_MANIFEST_NAMES:
            break
    return _capped(names)


def _composer_names(path: str) -> list[str]:
    """Package names of `require` and `require-dev` in a composer.json (PHP)."""
    text = _read_text_capped(path)
    try:
        data = json.loads(text) if text is not None else None
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    names: list[str] = []
    for key in ("require", "require-dev"):
        section = data.get(key)
        if isinstance(section, dict):
            names.extend(n for n in section if isinstance(n, str))
    return _capped(names)


def _gomod_names(path: str) -> list[str]:
    text = _read_text_capped(path)
    if text is None:
        return []
    names, in_block = [], False
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("//"):
            continue
        if in_block:
            if s.startswith(")"):
                in_block = False
            else:
                names.append(s.split()[0])
        elif s.startswith("require (") or s == "require(":
            in_block = True
        elif s.startswith("require "):
            parts = s.split()
            if len(parts) >= 2:
                names.append(parts[1])
        if len(names) >= _MAX_MANIFEST_NAMES:
            break
    return _capped(names)


def _xml_or_gradle_names(path: str, fn: str) -> list[str]:
    text = _read_text_capped(path)
    if text is None:
        return []
    if fn.endswith(".csproj") or fn.endswith(".props") or fn.endswith(".targets"):
        return _capped_finditer(_PKGREF, text, 1)
    if fn == "pom.xml":
        return _capped_finditer(_POM_ARTIFACT, text, 1)
    return _capped_finditer(_GRADLE_COORD, text, 2)  # build.gradle(.kts): match the artifact id


def _gemfile_names(path: str) -> list[str]:
    text = _read_text_capped(path)
    return _capped_finditer(_GEM, text, 1) if text is not None else []


_LOCK_NAME = re.compile(r'name\s*=\s*"([^"]+)"')


def _toml_lock_names(path: str) -> list[str]:
    """The `name` of each `[[package]]` of poetry.lock, uv.lock and Cargo.lock. Line-oriented, as the
    manifest readers: the 3.9 floor has no stdlib TOML."""
    text = _read_text_capped(path)
    if text is None:
        return []
    names: list[str] = []
    in_package = False
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("["):
            in_package = s == "[[package]]"
            continue
        m = _LOCK_NAME.fullmatch(s) if in_package else None
        if m:
            names.append(m.group(1))
            in_package = False
            if len(names) >= _MAX_MANIFEST_NAMES:
                break
    return names


def _gosum_names(path: str) -> list[str]:
    """The module path of each line of go.sum (each module once)."""
    text = _read_text_capped(path)
    names = dict.fromkeys(ln.split()[0] for ln in (text or "").splitlines() if ln.strip())
    return list(names)[:_MAX_MANIFEST_NAMES]


def _npm_lock_names(path: str) -> list[str]:
    """package-lock.json: the keys of `packages` (`node_modules/a/node_modules/b` is b; versions 2
    and 3) and the nested `dependencies` (version 1). A file that does not parse names nothing."""
    text = _read_text_capped(path)
    try:
        data = json.loads(text) if text is not None else None
    except (ValueError, RecursionError):
        return []
    if not isinstance(data, dict):
        return []
    names: list[str] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        names += [k.rsplit("node_modules/", 1)[1] for k in packages if "node_modules/" in k]
    stack = [data.get("dependencies")]
    while stack and len(names) < _MAX_MANIFEST_NAMES:
        deps = stack.pop()
        if isinstance(deps, dict):
            for name, value in deps.items():
                names.append(name)
                if isinstance(value, dict):
                    stack.append(value.get("dependencies"))
    return list(dict.fromkeys(names))[:_MAX_MANIFEST_NAMES]


# Lock files: they name every library that an install pulls in, the indirect ones too.
_LOCK_FILES = {"package-lock.json": ("npm", _npm_lock_names), "poetry.lock": ("pypi", _toml_lock_names),
               "uv.lock": ("pypi", _toml_lock_names), "cargo.lock": ("cargo", _toml_lock_names),
               "go.sum": ("go", _gosum_names)}


def scan_dependency_crypto(pack: Pack, roots: list[str], target: str = "codebase") -> list[Finding]:
    """Flag declared dependencies known to provide quantum-vulnerable crypto (advisory inventory).

    Reads dependency manifests in the tree — `requirements*.txt` / `*-requirements.txt` /
    `requirements*.in`, `pyproject.toml`, `Pipfile`, `setup.cfg` (pypi); `package.json` (npm);
    `Cargo.toml`; `go.mod`; `Gemfile`; `pom.xml` / `*.gradle(.kts)` (maven); `*.csproj` / `.props` /
    `.targets` (nuget) — and matches declared dependency names against the pack's
    `crypto_dependencies`, so a migration plan can see *which libraries* bring classical crypto in,
    not just where it's called in source. The TOML/INI manifests are read with small line-oriented
    parsers (no stdlib TOML on the 3.9 floor), so exotic layouts may be missed: high precision,
    best-effort recall.

    Lock files (`package-lock.json`, `poetry.lock`, `uv.lock`, `Cargo.lock`, `go.sum`) name the
    libraries that come in INDIRECTLY (`cryptography` through `paramiko`). A crypto library in a lock
    file that no manifest of the same folder declares is a `transitive` finding: in the inventory and
    the CBOM, not in the worklist of a migration plan.
    """
    if not pack.crypto_dependencies:
        return []
    # index by (ecosystem, normalized-name); ecosystem "" matches any.
    index: dict[tuple[str, str], CryptoDependency] = {}
    for d in pack.crypto_dependencies:
        index[(d.ecosystem, normalize_name(d.name))] = d
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    direct: set[tuple[str, str, str]] = set()                    # (folder, ecosystem, library)
    locked: list[tuple[str, str, CryptoDependency, str, str]] = []  # (folder, eco, library, file, name)
    for root in roots:
        rp = Path(root)
        if not rp.is_dir():
            continue
        base = len(rp.resolve().parts)
        for dirpath, dirnames, filenames in os.walk(rp.resolve(), onerror=lambda _e: None):
            if len(Path(dirpath).parts) - base >= _MAX_WALK_DEPTH:
                dirnames[:] = []
            _crypto_prune(dirpath, dirnames)
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                low = fn.lower()
                if fn == "package.json":
                    eco, names = "npm", _npm_manifest_names(full)
                elif _is_requirements_file(fn):
                    eco, names = "pypi", _requirements_names(full)
                elif low == "pyproject.toml":
                    eco, names = "pypi", _pyproject_names(full)
                elif low == "pipfile":
                    eco, names = "pypi", _pipfile_names(full)
                elif low == "setup.cfg":
                    eco, names = "pypi", _setupcfg_names(full)
                elif low == "cargo.toml":
                    eco, names = "cargo", _cargo_names(full)
                elif low == "go.mod":
                    eco, names = "go", _gomod_names(full)
                elif low == "composer.json":
                    eco, names = "composer", _composer_names(full)
                elif low == "gemfile":
                    eco, names = "rubygems", _gemfile_names(full)
                elif low == "pom.xml" or low.endswith((".gradle", ".gradle.kts")):
                    eco, names = "maven", _xml_or_gradle_names(full, low)
                elif low.endswith((".csproj", ".props", ".targets")):
                    eco, names = "nuget", _xml_or_gradle_names(full, low)
                elif low in _LOCK_FILES:
                    eco, reader = _LOCK_FILES[low]
                    names = reader(full)
                else:
                    continue
                is_lock = low in _LOCK_FILES
                for name in names:
                    nn = normalize_name(name)
                    if eco == "go":
                        nn = re.sub(r"/v\d+$", "", nn)      # github.com/golang-jwt/jwt/v5 is jwt
                    dep = index.get((eco, nn)) or index.get(("", nn))
                    if dep is None:
                        continue
                    key = (dep.name, full)
                    if key in seen:
                        continue
                    seen.add(key)
                    if is_lock:
                        locked.append((dirpath, eco, dep, full, fn))
                        continue
                    direct.add((dirpath, eco, dep.name))
                    algos = ", ".join(dep.algorithms) if dep.algorithms else "classical crypto"
                    note = f" — {dep.note}" if dep.note else ""
                    out.append(Finding(target, "quantum-dependency",
                                       f"{dep.name} ({eco}) provides {algos}{note}",
                                       location=full, ecosystem=eco))
                    if len(out) >= _MAX_DEP_FINDINGS:
                        return out
    for dirpath, eco, dep, full, fn in locked:
        if (dirpath, eco, dep.name) in direct or len(out) >= _MAX_DEP_FINDINGS:
            continue                     # declared: the manifest finding states it
        algos = ", ".join(dep.algorithms) if dep.algorithms else "classical crypto"
        out.append(Finding(target, "quantum-dependency",
                           f"{dep.name} ({eco}) provides {algos} — transitive: in {fn}, not declared in a "
                           "manifest of this folder", location=full, ecosystem=eco, transitive=True))
    return out
