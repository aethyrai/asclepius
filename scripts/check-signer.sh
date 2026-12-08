#!/usr/bin/env sh
# Run a built signer program directly, without the Python tool, and check how it behaves.
#
# Usage:
#   scripts/check-signer.sh PROGRAM
#
# It checks that the program is ready, that it makes a key, signs and verifies, that a changed
# message gives exit 1, and that with FIPS 140-3 mode off (GODEBUG=fips140=off) each key operation
# gives exit 2 and no byte of output. Exit 1 with one line: a check failed.
set -eu

fail() {
  echo "check-signer: $*" >&2
  exit 1
}

[ $# -eq 1 ] && [ -x "$1" ] || { echo "usage: check-signer.sh PROGRAM" >&2; exit 2; }
PROGRAM=$(CDPATH='' cd -- "$(dirname -- "$1")" && pwd)/$(basename -- "$1")
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

info=$("$PROGRAM" info) || fail "info failed"
case "$info" in
  *'"ready":true'*) ;;
  *) fail "the program is not ready: $info" ;;
esac
build=$(printf '%s' "$info" | sed -n 's/.*"module_build":"\([^"]*\)".*/\1/p')

"$PROGRAM" keygen --secret-out k.sec --public-out k.pub > keygen.out || fail "keygen failed"
[ "$(wc -c < k.sec | tr -d ' ')" = 32 ] || fail "the secret key does not have 32 bytes"
[ "$(wc -c < k.pub | tr -d ' ')" = 1952 ] || fail "the public key does not have 1952 bytes"

printf 'the evidence' > message
"$PROGRAM" sign --secret k.sec --expect-build "$build" < message > sign.out || fail "sign failed"
sed -n 's/.*"signature":"\([^"]*\)".*/\1/p' sign.out > signature.b64
base64 -d < signature.b64 > message.sig 2>/dev/null || base64 -D < signature.b64 > message.sig
[ "$(wc -c < message.sig | tr -d ' ')" = 3309 ] || fail "the signature does not have 3309 bytes"

"$PROGRAM" verify --public k.pub --signature message.sig < message || fail "verify refused a good signature"
code=0
printf 'the evidence.' | "$PROGRAM" verify --public k.pub --signature message.sig 2>/dev/null || code=$?
[ "$code" -eq 1 ] || fail "verify gave exit $code for a changed message: want exit 1"

# With FIPS 140-3 mode off the program does no key operation.
off() {
  name=$1
  shift
  code=0
  GODEBUG=fips140=off "$PROGRAM" "$@" < message > off.out 2> off.err || code=$?
  [ "$code" -eq 2 ] || fail "$name with FIPS 140-3 mode off gave exit $code: want exit 2"
  [ ! -s off.out ] || fail "$name with FIPS 140-3 mode off wrote output"
}
off keygen keygen --secret-out off.sec --public-out off.pub
[ ! -e off.sec ] && [ ! -e off.pub ] || fail "keygen with FIPS 140-3 mode off made a file"
off sign sign --secret k.sec --expect-build "$build"
off verify verify --public k.pub --signature message.sig

echo "check-signer: ok ($build)"
