#!/usr/bin/env sh
# Build a single-file, air-gapped asclepius binary (asclepius.pyz) using only the
# Python standard library (zipapp). The output runs on any machine with Python
# 3.9+ and NO internet — packs and schema are bundled and self-extracted on first
# run (see asclepius/_bootstrap.py).
#
# Usage:
#   scripts/build-binary.sh                 # build dist/asclepius.pyz
#   ASC_FIND_LINKS=/path/to/wheels scripts/build-binary.sh   # offline build (no PyPI)
#
# Note: the BUILD needs PyYAML and dilithium-py available (from PyPI, or a local
# wheel dir via ASC_FIND_LINKS — both are pure-Python / py3-none-any capable). The
# resulting binary itself needs neither network nor pip: dilithium-py (ML-DSA,
# FIPS 204) is bundled so `verify` and `attest` work air-gapped.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
DIST="$ROOT/dist"
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

PY=${PYTHON:-python3}
OUT="$DIST/asclepius.pyz"

echo "asclepius: building air-gapped binary"
echo "  python : $($PY --version 2>&1)"
echo "  staging: $STAGE"

# Build pip args as positional params so an attacker-influenced value can't
# word-split into extra flags (e.g. ASC_FIND_LINKS smuggling --extra-index-url).
set -- --target "$STAGE" --no-compile --upgrade
if [ -n "${ASC_FIND_LINKS:-}" ]; then
  if [ ! -d "$ASC_FIND_LINKS" ]; then
    echo "error: ASC_FIND_LINKS is not a directory: $ASC_FIND_LINKS" >&2
    exit 2
  fi
  echo "  offline: --no-index --find-links $ASC_FIND_LINKS"
  set -- "$@" --no-index --find-links "$ASC_FIND_LINKS"
fi

# Install the package + its runtime dep (PyYAML) + the `verify` extra (dilithium-py,
# pure-Python ML-DSA) as real files into staging. Without dilithium-py the binary
# would fail closed (exit 2) on `verify` / `--require-signature` on any host that
# lacks it — i.e. exactly the air-gapped hosts the binary is for.
# Pinned to python/uv.lock via scripts/binary-constraints.txt so the binary is reproducible.
"$PY" -m pip install "$@" -c "$ROOT/scripts/binary-constraints.txt" "$ROOT/python[verify]"

# Fail the build (not the air-gapped operator) if the verifier didn't land.
if [ ! -d "$STAGE/dilithium_py" ]; then
  echo "error: dilithium-py was not installed into the archive; signature verification would fail closed" >&2
  exit 2
fi

# Keep third-party license notices before the dist-info metadata is dropped below
# (PyYAML and dilithium-py are MIT, which requires shipping their notice), plus our own.
mkdir -p "$STAGE/licenses"
cp "$ROOT/LICENSE" "$STAGE/licenses/asclepius-LICENSE"
cp "$ROOT/NOTICE" "$STAGE/licenses/asclepius-NOTICE"
# the licence of the two dashboard fonts (Atkinson Hyperlegible Next and Mono, OFL 1.1)
cp "$ROOT/python/src/asclepius/web/OFL.txt" "$STAGE/licenses/atkinson-hyperlegible-OFL.txt"
for info in "$STAGE"/*.dist-info; do
  [ -d "$info" ] || continue
  pkg=$(basename "$info" .dist-info)
  pkg=${pkg%%-*}                      # "pyyaml-6.0.3" -> "pyyaml"
  case "$pkg" in asclepius_scan) continue ;; esac   # ours is copied from the repo root above
  found=0
  for lic in "$info"/licenses/* "$info"/LICENSE* "$info"/LICENCE* "$info"/COPYING*; do
    [ -f "$lic" ] || continue
    cp "$lic" "$STAGE/licenses/$pkg-$(basename "$lic")"
    found=1
  done
  if [ "$found" -eq 0 ]; then
    echo "error: no license file found for bundled dependency '$pkg' ($info)" >&2
    exit 2
  fi
done

# Make the archive genuinely portable + lean:
#  - strip compiled extension modules (e.g. PyYAML's _yaml *.so): they are
#    platform/ABI-specific, cannot be loaded from inside a zip anyway, and we use
#    only the pure-Python YAML loader — so the one binary runs on any OS/arch.
#  - drop console-script shims (our entry is the top-level __main__.py) and
#    *.dist-info metadata (unused at runtime; just bloat — license texts were
#    preserved under licenses/ above).
find "$STAGE" -type f \( -name '*.so' -o -name '*.pyd' -o -name '*.dylib' \) -delete
rm -rf "${STAGE:?}/bin" 2>/dev/null || true
find "$STAGE" -maxdepth 1 -type d -name '*.dist-info' -exec rm -rf {} + 2>/dev/null || true

# Top-level archive entry: run the bundled-data bootstrap, then the CLI.
cat > "$STAGE/__main__.py" <<'PYEOF'
import sys

from asclepius.__main__ import run

sys.exit(run())
PYEOF

mkdir -p "$DIST"
"$PY" -m zipapp "$STAGE" --compress --python "/usr/bin/env python3" --output "$OUT"
chmod +x "$OUT"

SIZE=$(du -h "$OUT" | cut -f1)
echo
echo "asclepius: built $OUT ($SIZE)"
echo "  run: $OUT list-packs"
echo "  or : $PY $OUT pq-scan ."
