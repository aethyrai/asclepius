"""`python -m asclepius` / .pyz entry point (asclepius/__main__.py)."""

from __future__ import annotations

import runpy
import subprocess
import sys
from pathlib import Path

import pytest

import asclepius
from asclepius import __main__ as entry
from asclepius import cli

SRC = Path(__file__).resolve().parent.parent / "src"


def test_run_delegates_to_cli_main(monkeypatch):
    monkeypatch.setattr(entry, "main", lambda: 7)
    assert entry.run() == 7


@pytest.mark.parametrize("rc", [0, 1, 2])
def test_module_main_exits_with_cli_return_code(monkeypatch, rc):
    monkeypatch.setattr(cli, "main", lambda: rc)
    monkeypatch.delitem(sys.modules, "asclepius.__main__", raising=False)
    with pytest.raises(SystemExit) as ei:
        runpy.run_module("asclepius", run_name="__main__")
    assert ei.value.code == rc


def test_python_dash_m_version_subprocess():
    import os

    env = {**os.environ, "PYTHONPATH": str(SRC) + os.pathsep + os.environ.get("PYTHONPATH", "")}
    r = subprocess.run([sys.executable, "-m", "asclepius", "--version"],  # noqa: S603
                       capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0
    assert asclepius.__version__ in (r.stdout + r.stderr)
