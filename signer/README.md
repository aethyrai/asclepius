# asclepius-signer

A small Go program that makes ML-DSA-65 keys (FIPS 204), signs and verifies. The Python tool
`asc` calls it for `keygen`, `sign`, `verify` and `attest`. The program uses the Go Cryptographic
Module v1.26.0, FIPS 140-3 certificate #5581. The record of the certificate is
[docs/standards/cmvp-5581-go-cryptographic-module.md](../docs/standards/cmvp-5581-go-cryptographic-module.md).

The program has no dependency outside the Go standard library.

## Commands

| Command | Input | Output | Exit |
|---|---|---|---|
| `info` | none | one JSON object | 0 |
| `keygen --secret-out FILE --public-out FILE` | none | two new files, then the `info` object | 0 or 2 |
| `sign --secret FILE --expect-build BUILD` | the message on standard input | one JSON object: the `info` fields and `signature` (base64) | 0 or 2 |
| `verify --public FILE --signature FILE` | the message on standard input | none | 0 valid, 1 not valid, 2 error |

Rules:

- On exit 1 and on exit 2 the program writes one line to standard error and no byte to standard
  output. An answer is whole or absent.
- The secret key is the 32-byte seed. The program reads it from a file. It is never an argument,
  never in the environment and never in the output.
- `keygen` does not replace a file. It makes the two files, or no file. The secret key has the mode
  0600. On a file system that cannot keep that mode, `keygen` refuses.
- The message has at most 64 MiB and at least one byte.
- `sign` is hedged, with the external interface and an empty context string.
- `sign` takes the module build that the caller expects, and refuses when its own build differs.

## The refusals

Before each key operation the program checks, in this order:

1. It has build information.
2. Its build setting `GOFIPS140` is `v1.26.0-cd900eea`: it is a build of the certified source archive.
3. The module that runs has the version `v1.26.0`.
4. FIPS 140-3 mode is on (`crypto/fips140.Enabled()`).
5. The platform is `linux/amd64`, `linux/arm64` or `darwin/arm64`.

When a check fails, the program gives exit 2. `info` never refuses: it reports `"ready": false` and
the reason.

## Build

The build needs the Go version in [GO_VERSION](GO_VERSION). `GO_VERSION` is the pin of the
toolchain. The line `go 1.27` in `go.mod` is the language level only. `go-checksums.txt` has the
SHA-256 of each Go archive, and `scripts/install-go.sh` downloads Go and compares the checksum.

```
sh scripts/build-signer.sh OUTDIR          # the release form
sh scripts/build-signer.sh --dev OUTDIR    # a development build
sh scripts/check-signer.sh OUTDIR/asclepius-signer
```

`scripts/build-signer.sh` writes `OUTDIR/asclepius-signer` and `OUTDIR/SIGNER.sha256`. The release
form does the checks of the security policy: the digest of the source archive
`lib/fips140/v1.26.0-cd900eea.zip`, the build with `GOFIPS140=v1.26.0`, and the line
`build GOFIPS140=v1.26.0-cd900eea` from `go version -m`. Then it asks the program itself. A mismatch
stops the build. The script builds for the machine that runs it. It does not build for another
platform.

## The development build

The pinned Go holds the certified source archive, so the script gives the release form. A Go
release before 1.27.5 does not hold it and cannot give that form. For the tests of that case,
`--dev` builds with the Go build tag `devmodule`. That build differs in one rule: it also
accepts the build setting `v1.26.0`, which is the same module version from the archive of the Go
release.

- Its `info`, and each statement that it signs, says `"release": false` and `"certificate": null`.
- The Python tool refuses it unless the variable `ASCLEPIUS_DEV_SIGNER=1` is set. Only the test
  suite sets that variable.
- `asc verify` does not accept a statement from it.
- No release ships it.

## Tests

```
cd signer
GOTOOLCHAIN=local go vet ./...
GOTOOLCHAIN=local go test ./...
GOTOOLCHAIN=local go test -tags devmodule ./...
```

The tests give the program their own measured values, so each refusal has a test on each machine.
`testdata/` holds the NIST ACVP vectors for ML-DSA-65. `scripts/check-signer.sh` runs a built
program directly: keys, a signature, a changed message, and FIPS 140-3 mode off.
