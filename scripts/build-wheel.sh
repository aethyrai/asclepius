#!/usr/bin/env sh
# Build the wheel of asclepius for THIS platform, with the signer program inside.
#
# Usage:
#   scripts/build-wheel.sh DIST          # the release form of the signer
#   scripts/build-wheel.sh --dev DIST    # a development build of the signer (for tests only)
#
# Steps: build the signer program into python/src/asclepius/_bin (scripts/build-signer.sh, with all
# of its checks), build the wheel from the source tree (`uv build --wheel`), and give it the tag of
# the platform (scripts/retag-wheel.py). A platform with no signer program gets no wheel.
# Exit 1 with one line: a step failed. Exit 2: wrong usage.
set -eu

usage() {
  echo "usage: build-wheel.sh [--dev] DIST" >&2
  exit 2
}

fail() {
  echo "build-wheel: $*" >&2
  exit 1
}

MODE=
if [ "${1-}" = "--dev" ]; then
  MODE=--dev
  shift
fi
[ $# -eq 1 ] || usage
case "$1" in
  -*|"") usage ;;
esac
DIST=$1
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)

platform="$(uname -s)/$(uname -m)"
case "$platform" in
  Linux/x86_64|Linux/amd64) TAG=manylinux2014_x86_64.musllinux_1_1_x86_64 ;;
  Linux/aarch64|Linux/arm64) TAG=manylinux2014_aarch64.musllinux_1_1_aarch64 ;;
  Darwin/arm64) TAG=macosx_13_0_arm64 ;;
  *) fail "no signer program exists for the platform $platform" ;;
esac

command -v uv >/dev/null 2>&1 || fail "no uv command: install uv (https://docs.astral.sh/uv/)"
PY=${PYTHON:-python3}

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

# shellcheck disable=SC2086  # MODE is empty or one word
sh "$ROOT/scripts/build-signer.sh" $MODE "$ROOT/python/src/asclepius/_bin" >&2 || fail "the signer build failed"
uv build --quiet --wheel --out-dir "$STAGE" "$ROOT/python" >&2 || fail "the wheel build failed"
set -- "$STAGE"/*-py3-none-any.whl
[ $# -eq 1 ] && [ -f "$1" ] || fail "the wheel build gave no py3-none-any wheel"
"$PY" -I "$ROOT/scripts/retag-wheel.py" "$1" "$TAG" "$DIST" || fail "the retag failed"
