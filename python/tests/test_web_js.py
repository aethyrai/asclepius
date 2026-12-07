"""Run the JavaScript tests of the dashboard (`node --test`, no npm package).

The 100% coverage gate measures Python only, so the logic of the page lives in the pure modules
`model.js`, `route.js` and `integrity.js`, and these tests hold it. Without Node the test skips,
unless ASCLEPIUS_REQUIRE_NODE=1 (CI and the export check set it): then it fails."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def test_dashboard_javascript_tests_pass():
    node = shutil.which("node")
    if node is None:
        if os.environ.get("ASCLEPIUS_REQUIRE_NODE") == "1":
            pytest.fail("node is required (ASCLEPIUS_REQUIRE_NODE=1) but not found")
        pytest.skip("node not installed")
    proc = subprocess.run(  # noqa: S603 — fixed argv, no shell
        [node, "--test", "python/tests/web/*.test.mjs"], cwd=ROOT, capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, proc.stdout[-4000:] + proc.stderr[-2000:]
