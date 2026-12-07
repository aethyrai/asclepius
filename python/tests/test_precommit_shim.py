"""The repo-root pyproject.toml exists only so pre-commit can `pip install .` the hooks. It must build
the SAME package as python/pyproject.toml (the source of truth): same name, version, runtime
dependencies, entry points and package data — else a hook would run a different asclepius."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

tomllib = pytest.importorskip("tomllib") if sys.version_info >= (3, 11) else None
pytestmark = pytest.mark.skipif(tomllib is None, reason="tomllib needs Python 3.11+")

ROOT = Path(__file__).resolve().parents[2]


def _load(p: Path) -> dict:
    with p.open("rb") as f:
        return tomllib.load(f)  # type: ignore[union-attr]


def test_root_shim_matches_the_real_project():
    shim, real = _load(ROOT / "pyproject.toml"), _load(ROOT / "python" / "pyproject.toml")
    for key in ("name", "version", "requires-python", "dependencies", "scripts", "license"):
        assert shim["project"].get(key) == real["project"].get(key), key
    assert shim["tool"]["setuptools"]["package-data"] == real["tool"]["setuptools"]["package-data"]
    assert shim["tool"]["setuptools"]["package-dir"] == {"": "python/src"}


def test_hooks_file_points_at_real_commands():
    hooks = (ROOT / ".pre-commit-hooks.yaml").read_text()
    assert "entry: asc pq-scan ." in hooks
    assert "asc scan" not in hooks  # the supply-chain scan was removed in 0.2.0
    assert "language: python" in hooks
