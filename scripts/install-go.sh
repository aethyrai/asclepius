#!/usr/bin/env sh
# Install the pinned Go toolchain from go.dev, and check its checksum.
#
# Usage:
#   scripts/install-go.sh DEST      # unpacks to DEST/go and prints DEST/go/bin
#
# The version is in signer/GO_VERSION. The checksums are in signer/go-checksums.txt: the values that
# go.dev publishes. A download with another checksum is removed, and the script gives exit 1.
# The variable GO_DL_BASE gives another download address (a mirror). The checksum stays the check.
set -eu

fail() {
  echo "install-go: $*" >&2
  exit 1
}

[ $# -eq 1 ] && [ -n "$1" ] || { echo "usage: install-go.sh DEST" >&2; exit 2; }
DEST=$1
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
VERSION=$(tr -d '[:space:]' < "$ROOT/signer/GO_VERSION")

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) arch=$(uname -m) ;;
esac
file="go$VERSION.$os-$arch.tar.gz"

want=$(awk -v f="$file" '$1 !~ /^#/ && $2 == f { print $1 }' "$ROOT/signer/go-checksums.txt")
[ -n "$want" ] || fail "no checksum for $file in signer/go-checksums.txt: this platform is not supported"

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
curl -sSfL -o "$STAGE/$file" "${GO_DL_BASE:-https://go.dev/dl}/$file" || fail "the download of $file failed"

if command -v sha256sum >/dev/null 2>&1; then
  got=$(sha256sum "$STAGE/$file" | cut -d' ' -f1)
else
  got=$(shasum -a 256 "$STAGE/$file" | cut -d' ' -f1)
fi
[ "$got" = "$want" ] || fail "the checksum of $file is $got and the recorded checksum is $want"

mkdir -p "$STAGE/unpacked"
tar -C "$STAGE/unpacked" -xzf "$STAGE/$file"
[ -x "$STAGE/unpacked/go/bin/go" ] || fail "$file has no go/bin/go"
mkdir -p "$DEST"
[ ! -e "$DEST/go" ] || fail "$DEST/go exists"
mv "$STAGE/unpacked/go" "$DEST/go"
(CDPATH='' cd -- "$DEST/go/bin" && pwd)
