"""Differential fuzz regression: every untrusted-input parser/scanner must FAIL CLOSED.

Seeded (deterministic, reproducible) random + malformed inputs. The contract: a parser may only
raise PackError (validation) — any other exception, or a hang, is a bug. This pins the hardening
from the hostile passes (e.g. the PyYAML ReaderError/ScannerError escape fuzzing found).
"""

import random

import pytest

from asclepius import engine, packs

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))

_YAML_TOKS = ["id:", "name:", "- ", "[", "]", "{", "}", "&a", "*a", "!!python/object", "<<:",
              "\n", "  ", "\t", '"', "'", ":", "|", ">", "#", "%YAML", "---", "...", "\x00", "0" * 40]


def test_safe_load_yaml_only_raises_packerror():
    for s in range(800):
        random.seed(s)
        txt = "".join(random.choice(_YAML_TOKS) for _ in range(random.randint(0, 50)))
        try:
            packs.safe_load_yaml(txt)
        except packs.PackError:
            pass  # the ONLY permitted exception — a raw yaml.YAMLError here would be the bug


@pytest.mark.parametrize("bad", [
    "id: x\nname: x\nk: \x00\n",      # NUL byte → ReaderError
    "{[[[unclosed",                    # ScannerError/ParserError
    "a: [" * 500,                      # deep nesting → RecursionError
])
def test_malformed_pack_yaml_is_packerror(bad):
    with pytest.raises(packs.PackError):
        packs.safe_load_yaml(bad)


def _rnd(depth=0):
    if depth > 4:
        return random.choice([0, "", None])
    t = random.random()
    if t < 0.3:
        return random.choice([0, -1, 2**63, True, None, "x", "a\nb", "|", "1.0|2"])
    if t < 0.6:
        return [_rnd(depth + 1) for _ in range(random.randint(0, 3))]
    keys = ["id", "name", "packages", "pypi", "npm", "versions", "ecosystem",
            "crypto_indicators", "patterns", "suspicious_files", "path_glob", "sha256", "status"]
    return {random.choice(keys): _rnd(depth + 1) for _ in range(random.randint(0, 4))}


def test_from_dict_only_raises_packerror_on_random_structures():
    for s in range(800):
        random.seed(s + 9999)
        data = _rnd()
        if not isinstance(data, dict):
            continue
        try:
            packs.from_dict(data)
        except packs.PackError:
            pass


def test_scanners_survive_random_bytes(tmp_path):
    names = ("a.py", "go.mod", "Cargo.toml", "pyproject.toml", "package.json",
             "x.pem", "b.json", "requirements.txt", "pom.xml", "Gemfile")
    for s in range(120):
        random.seed(s + 4242)
        d = tmp_path / f"d{s}"
        d.mkdir()
        for nm in names:
            (d / nm).write_bytes(bytes(random.randint(0, 255) for _ in range(random.randint(0, 400))))
        engine.scan_crypto(PACK, [str(d)])              # must not raise/hang
        engine.scan_dependency_crypto(PACK, [str(d)])
        engine.scan_certificates([str(d)])
