#!/usr/bin/env sh
# Build the signer program, asclepius-signer, and check what was built.
#
# Usage:
#   scripts/build-signer.sh OUTDIR          # the release form
#   scripts/build-signer.sh --dev OUTDIR    # a development build (signer/README.md)
#
# It writes OUTDIR/asclepius-signer and OUTDIR/SIGNER.sha256, or it writes nothing.
# Exit 1 with one line: a check failed. Exit 2: wrong usage.
#
# The release form follows the security policy of FIPS 140-3 certificate #5581
# (docs/standards/cmvp-5581-go-cryptographic-module.md):
#   1. The Go tree holds lib/fips140/v1.26.0-cd900eea.zip, and the file has the digest of the policy.
#   2. The build uses GOFIPS140=v1.26.0.
#   3. `go version -m` of the program shows the line "build GOFIPS140=v1.26.0-cd900eea".
#   4. The program itself reports that it is ready and that it is a release build.
# Each build has its own empty Go caches, so the source of the module is the archive of step 1.
#
# The Go command is `go` from PATH, or the file that the variable GO names. It must be the version
# in signer/GO_VERSION. The program is built for the machine that runs this script: the script
# removes GOOS and GOARCH.
set -eu

ARCHIVE=v1.26.0-cd900eea.zip
ARCHIVE_SHA256=9d85129ac28dfceee1634777673d2f712557d16da31534e608dd36a507be2912
MODULE=v1.26.0
CERTIFIED=v1.26.0-cd900eea

usage() {
  echo "usage: build-signer.sh [--dev] OUTDIR" >&2
  exit 2
}

fail() {
  echo "build-signer: $*" >&2
  exit 1
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

DEV=0
if [ "${1-}" = "--dev" ]; then
  DEV=1
  shift
fi
[ $# -eq 1 ] || usage
case "$1" in
  -*|"") usage ;;
esac
OUTDIR=$1

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
GO=${GO:-go}
command -v "$GO" >/dev/null 2>&1 || fail "no Go command: $GO"

# No setting of the caller reaches the build: not a variable of the shell, and not the Go environment
# file (GOENV=off). The build takes no other toolchain (GOTOOLCHAIN=local) and it does not reach the
# network (GOPROXY=off: the program has no dependency).
unset GOOS GOARCH GOEXPERIMENT GOAMD64 GOARM64
export GOENV=off GOFLAGS='' GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 GOFIPS140=$MODULE

STAGE=$(mktemp -d)
# Go makes the files of its module cache read-only.
trap 'chmod -R u+w "$STAGE" 2>/dev/null; rm -rf "$STAGE"' EXIT
program="$STAGE/asclepius-signer"

# The Go command unpacks the source archive of the module into its module cache and compiles that
# copy. It does not compare the copy with the archive again. So each build gets a new, empty module
# cache and build cache: the archive in GOROOT is then the one source of the module.
export GOMODCACHE="$STAGE/modcache" GOCACHE="$STAGE/gocache"
mkdir "$GOMODCACHE" "$GOCACHE"

# The Go version is pinned. `go version` prints "go version go1.27.4 linux/amd64".
PINNED=go$(tr -d '[:space:]' < "$ROOT/signer/GO_VERSION")
version=$("$GO" version) || fail "\`$GO version\` failed"
case "$version" in
  "go version $PINNED "*) ;;
  *) fail "this Go is \"$version\": the build needs $PINNED (signer/GO_VERSION)" ;;
esac

GOROOT_DIR=$("$GO" env GOROOT) || fail "\`$GO env GOROOT\` failed"

if [ "$DEV" -eq 0 ]; then
  archive="$GOROOT_DIR/lib/fips140/$ARCHIVE"
  [ -f "$archive" ] || fail "this Go has no lib/fips140/$ARCHIVE: it does not hold the certified source archive"
  got=$(sha256_of "$archive")
  [ "$got" = "$ARCHIVE_SHA256" ] || fail "the digest of lib/fips140/$ARCHIVE is $got: it is not the certified source archive"
fi

if [ "$DEV" -eq 1 ]; then
  (cd "$ROOT/signer" && "$GO" build -trimpath -buildvcs=false -tags devmodule -o "$program" .) || fail "the build failed"
else
  (cd "$ROOT/signer" && "$GO" build -trimpath -buildvcs=false -o "$program" .) || fail "the build failed"
fi
[ -f "$program" ] || fail "the build gave no program"

# The check of the security policy: the build setting that the program carries.
setting=$("$GO" version -m "$program" | sed -n 's/^[[:space:]]*build[[:space:]]\{1,\}GOFIPS140=//p')
if [ "$DEV" -eq 1 ]; then
  case "$setting" in
    "$CERTIFIED"|"$MODULE") ;;
    *) fail "the program has the line \"build GOFIPS140=$setting\": a development build needs GOFIPS140=$MODULE or GOFIPS140=$CERTIFIED" ;;
  esac
else
  [ "$setting" = "$CERTIFIED" ] || fail "the program has the line \"build GOFIPS140=$setting\": a release needs the line \"build GOFIPS140=$CERTIFIED\""
fi

# The program's own word. The output of `info` is one JSON object on one line, with no space.
info=$("$program" info) || fail "\`asclepius-signer info\` failed"
has() {
  case "$info" in
    *"$1"*) return 0 ;;
  esac
  return 1
}
has '"ready":true' || fail "info: the program is not ready: $info"
has "\"module_build\":\"$setting\"" || fail "info: the program does not report the module build $setting: $info"
if [ "$DEV" -eq 1 ]; then
  has '"release":false' || fail "info: a development build reports \"release\": true: $info"
  has '"certificate":null' || fail "info: a development build names a certificate: $info"
else
  has '"release":true' || fail "info: the program is not a release build: $info"
  has '"certificate":"CMVP #5581"' || fail "info: the program does not name the certificate: $info"
fi

digest=$(sha256_of "$program")
printf '%s  asclepius-signer\n' "$digest" > "$STAGE/SIGNER.sha256"
mkdir -p "$OUTDIR"
chmod 755 "$program"
mv -f "$program" "$OUTDIR/asclepius-signer"
mv -f "$STAGE/SIGNER.sha256" "$OUTDIR/SIGNER.sha256"
echo "build-signer: $OUTDIR/asclepius-signer ($setting, sha256 $digest)"
