#!/usr/bin/env sh
# Install asclepius for the GitHub Action (action.yml).
#
# The Action runs the tree that the user pinned (a tag, or the full commit SHA of a tag). When the
# runner is a platform with a signer program, the script downloads the wheel of that platform from
# the GitHub Release v<version of the tree>, checks it against the SHA256SUMS of that release, and
# then against the pinned tree itself (scripts/action-verify-wheel.py): each Python file must be the
# file of the tree, and the signer program must have the digest that the tree records. Only then it
# installs the wheel. A ref whose code is not that release (a branch, another commit), a runner with no
# signer program (Windows, an Intel Mac) or a release that cannot be downloaded: the code of the ref
# from source, which scans and does not sign. A release whose signer program is not the one that the
# tree records: exit 1, nothing installed.
#
# Input, from the environment: ACTION_PATH, RUNNER_OS, RUNNER_ARCH.
# ASC_RELEASE_BASE changes the download address (the tests use it).
set -eu

fail() {
  echo "::error::asclepius: $*" >&2
  exit 1
}

from_source() {
  echo "::notice::asclepius: $1. The Action installs the code of this ref from source: it scans, and it does not sign. Pin the Action to a release tag, or to the commit SHA of a release tag, to sign."
  python -m pip install "$ACTION_PATH/python"
  exit 0
}

version=$(sed -n 's/^version = "\([^"]*\)"$/\1/p' "$ACTION_PATH/python/pyproject.toml")
case "${RUNNER_OS:-}/${RUNNER_ARCH:-}" in
  Linux/X64) tag=manylinux2014_x86_64.musllinux_1_1_x86_64 platform=linux-amd64 ;;
  Linux/ARM64) tag=manylinux2014_aarch64.musllinux_1_1_aarch64 platform=linux-arm64 ;;
  macOS/ARM64) tag=macosx_13_0_arm64 platform=darwin-arm64 ;;
  *) from_source "no signer program exists for the runner ${RUNNER_OS:-}/${RUNNER_ARCH:-}" ;;
esac

wheel="asclepius_scan-$version-py3-none-$tag.whl"
base="${ASC_RELEASE_BASE:-https://github.com/aethyrai/asclepius/releases/download}/v$version"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -sSfL -o "$work/SHA256SUMS" "$base/SHA256SUMS" && curl -sSfL -o "$work/$wheel" "$base/$wheel" \
  || from_source "the release v$version has no $wheel that this runner can download"
want=$(awk -v f="$wheel" '$2 == f { print $1 }' "$work/SHA256SUMS")
got=$(python -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$work/$wheel")
[ -n "$want" ] && [ "$got" = "$want" ] || fail "the checksum of $wheel is $got and SHA256SUMS gives '$want'"

code=0
python "$ACTION_PATH/scripts/action-verify-wheel.py" "$work/$wheel" "$platform" "$ACTION_PATH" > "$work/deps" \
  2> "$work/why" || code=$?
case "$code" in
  0) ;;
  3) from_source "the release v$version is not the code of this ref ($(cat "$work/why"))" ;;
  *) fail "$(cat "$work/why")" ;;
esac
python -m pip install --no-deps "$work/$wheel"
# shellcheck disable=SC2046  # one dependency specification per line, with no space in it
python -m pip install $(cat "$work/deps")
