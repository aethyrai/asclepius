#!/usr/bin/env sh
# Build a single-file, air-gapped asclepius binary (asclepius.pyz) using only the
# Python standard library (zipapp). The output runs on any machine with Python
# 3.9+ and NO internet — packs and schema are bundled and self-extracted on first
# run (see asclepius/_bootstrap.py).
#
# Usage:
#   scripts/build-binary.sh                 # build dist/asclepius.pyz
#   ASC_FIND_LINKS=/path/to/wheels scripts/build-binary.sh   # offline build (no PyPI)
#   ASC_SIGNERS=dist scripts/build-binary.sh   # name the signer programs of a release (see below)
#
# Note: the BUILD needs PyYAML available (from PyPI, or a local wheel dir via
# ASC_FIND_LINKS). The resulting binary itself needs neither network nor pip.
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

# Install the package and its one runtime dependency (PyYAML) as real files into staging.
# Pinned to python/uv.lock via scripts/binary-constraints.txt so the binary is reproducible.
# The archive holds no ML-DSA code: the commands that sign and verify call the signer program
# (asclepius-signer), which is a file beside the binary.
"$PY" -m pip install "$@" -c "$ROOT/scripts/binary-constraints.txt" "$ROOT/python"

# The archive holds no signer program: the program runs from a file beside asclepius.pyz, which the
# tool checks against a digest INSIDE the archive. ASC_SIGNERS names a directory with the programs of
# the release (asclepius-signer-linux-amd64, -linux-arm64, -darwin-arm64): their digests go into
# asclepius/_bin/SIGNER.sha256. Without it the binary scans, and its signing commands refuse.
rm -rf "${STAGE:?}/asclepius/_bin"
if [ -n "${ASC_SIGNERS:-}" ]; then
  [ -d "$ASC_SIGNERS" ] || { echo "error: ASC_SIGNERS is not a directory: $ASC_SIGNERS" >&2; exit 2; }
  mkdir "$STAGE/asclepius/_bin"
  for platform in darwin-arm64 linux-amd64 linux-arm64; do
    program="$ASC_SIGNERS/asclepius-signer-$platform"
    [ -f "$program" ] || continue
    digest=$("$PY" -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$program")
    printf '%s  asclepius-signer-%s\n' "$digest" "$platform" >> "$STAGE/asclepius/_bin/SIGNER.sha256"
  done
  [ -s "$STAGE/asclepius/_bin/SIGNER.sha256" ] || {
    echo "error: ASC_SIGNERS has no asclepius-signer-<os>-<arch> file: $ASC_SIGNERS" >&2; exit 2; }
  echo "  signers: $(wc -l < "$STAGE/asclepius/_bin/SIGNER.sha256" | tr -d ' ') digest(s) from $ASC_SIGNERS"
fi

# Keep third-party license notices before the dist-info metadata is dropped below
# (PyYAML is MIT, which requires shipping its notice), plus our own.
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
