#!/usr/bin/env sh
# Install asclepius for the GitHub Action (action.yml).
#
# When the Action is used at a release tag (for example aethyrai/asclepius@v0.2.0) and the runner is
# a platform with a signer program, it installs the wheel of that platform from the GitHub Release
# of the tag, after a check against the SHA256SUMS file of the same release. That wheel holds the
# signer program. Each other case (a branch, a commit, another version, Windows, an Intel Mac)
# installs the code of the ref from source: it scans, and its signing commands refuse.
#
# Input, from the environment: ACTION_PATH, ACTION_REF, RUNNER_OS, RUNNER_ARCH.
# ASC_RELEASE_BASE changes the download address (the tests use it).
set -eu

fail() {
  echo "::error::asclepius: $*" >&2
  exit 1
}

from_source() {
  echo "::notice::asclepius: $1. The Action installs the code of this ref from source: it scans, and it does not sign. Use a release tag of the Action to sign."
  python -m pip install "$ACTION_PATH/python"
  exit 0
}

version=$(sed -n 's/^version = "\([^"]*\)"$/\1/p' "$ACTION_PATH/python/pyproject.toml")
[ "${ACTION_REF:-}" = "v$version" ] || from_source "the ref '${ACTION_REF:-}' is not the release tag v$version"

case "${RUNNER_OS:-}/${RUNNER_ARCH:-}" in
  Linux/X64) tag=manylinux2014_x86_64.musllinux_1_1_x86_64 ;;
  Linux/ARM64) tag=manylinux2014_aarch64.musllinux_1_1_aarch64 ;;
  macOS/ARM64) tag=macosx_13_0_arm64 ;;
  *) from_source "no signer program exists for the runner ${RUNNER_OS:-}/${RUNNER_ARCH:-}" ;;
esac

wheel="asclepius_scan-$version-py3-none-$tag.whl"
base="${ASC_RELEASE_BASE:-https://github.com/aethyrai/asclepius/releases/download}/$ACTION_REF"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -sSfL -o "$work/SHA256SUMS" "$base/SHA256SUMS" || fail "cannot download SHA256SUMS of the release $ACTION_REF"
curl -sSfL -o "$work/$wheel" "$base/$wheel" || fail "the release $ACTION_REF has no $wheel"
want=$(awk -v f="$wheel" '$2 == f { print $1 }' "$work/SHA256SUMS")
got=$(python -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$work/$wheel")
[ -n "$want" ] && [ "$got" = "$want" ] || fail "the checksum of $wheel is $got and SHA256SUMS gives '$want'"
python -m pip install "$work/$wheel"
