# FIPS 140-3 certificate #5581: Go Cryptographic Module v1.26.0

asclepius signs and verifies with this module. This record gives the certificate, the security
policy, and each value that the signer program (`signer/`) and its build script
(`scripts/build-signer.sh`) take from them.

## The certificate

| Field | Value |
|---|---|
| Certificate | Cryptographic Module Validation Program (CMVP) certificate #5581 |
| URL | https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581 |
| Module name | Go Cryptographic Module |
| Vendor | Geomys LLC |
| Standard | FIPS 140-3 |
| Status | Active |
| Sunset date | 2031-11-12 |
| Overall level | 1 |
| Module type | Software |
| Validation history | 2026-11-13 (Initial), 2026-11-20 (Update). Laboratory: Lightship Security, Inc. |
| Read | 2026-12-08 |

The caveat of the certificate:

> When operated in approved mode. No assurance of minimum security of SSPs (e.g., keys, bit strings) that are externally loaded, or of SSPs established with externally loaded SSPs.

Note for asclepius: "SSP" is a sensitive security parameter. `asc sign` and `asc attest` read the
secret key from a file. That key is externally loaded. The certificate gives no assurance for the
strength of a key that the module did not make in the same run. Make a key with `asc keygen` and
protect the file.

## The security policy

| Field | Value |
|---|---|
| Title | Go Cryptographic Module, FIPS 140-3 Non-Proprietary Security Policy |
| Date on the title page | Oct 29, 2026 |
| URL | https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf |
| Retrieved | 2026-12-08 |
| SHA-256 of the PDF | `7e2d99511cae84fe6ebe8acc4c2534a272c04c9fcb540caa4c8c1133c1a110ea` |
| Length | 84 pages |

## The source archive and the build check

Section 11.1, "Installation, Initialization, and Startup Procedures", page 83:

> The module fips.o can be obtained by building the source code in the lib/fips140/v1.26.0-cd900eea.zip archive, included in the latest Go source distribution available at https://go.dev/dl.

> The archive can be verified by issuing the command

> sha256sum lib/fips140/v1.26.0-cd900eea.zip

> and ensuring the SHA2-256 digest matches

> 9d85129ac28dfceee1634777673d2f712557d16da31534e608dd36a507be2912

> The set of files in the archive verified as specified above is the complete set of source files of the validated module, and it shall be used unmodified in the build process.

The policy then gives the build command, page 83:

> GOFIPS140=v1.26.0 "$GOROOT/bin/go" build # or equivalent

Page 84:

> Once the application (at $APPBIN) is compiled, the status of the module can be verified with the following command (or equivalent).

> "$GOROOT/bin/go" version -m "$APPBIN"

> If the output includes a line matching the following, the module has been configured correctly and can be operated in approved mode.

> build GOFIPS140=v1.26.0-cd900eea

Section 5.3, "Open-Source Parameters", page 63:

> The version of the Go toolchain used to build the module should be the same as the one of the Go Programming Language distribution which contains the lib/fips140/v1.26.0-cd900eea.zip file.

Note for asclepius: `scripts/build-signer.sh` does these steps for a release. It compares the
digest of the archive, builds with `GOFIPS140=v1.26.0`, and requires the line
`build GOFIPS140=v1.26.0-cd900eea` from `go version -m`. A mismatch stops the build.

The Go command unpacks the archive into its module cache and compiles that copy. It does not compare
the copy with the archive again. So the script builds from an empty module cache and an empty build
cache each time. The archive that the script compared is then the source of the module.

The Go release that the project builds with is Go 1.27.5, of 2026-12-08. It holds the certified
archive: `lib/fips140/v1.26.0-cd900eea.zip` is in the archive of that release for linux/amd64, for
linux/arm64 and for darwin/arm64, and in each of the three downloaded files it has the SHA-256 that
the policy gives. `signer/GO_VERSION` names the release, and `signer/go-checksums.txt` has the
checksum of each of the three downloads.

Go 1.26.12, of the 1.26 release line, also holds the certified archive. On 2026-12-08 the three
downloads `go1.26.12.linux-amd64.tar.gz`, `go1.26.12.linux-arm64.tar.gz` and
`go1.26.12.darwin-arm64.tar.gz` had the SHA-256 that go.dev publishes, and in each of them
`lib/fips140/v1.26.0-cd900eea.zip` has the SHA-256
`9d85129ac28dfceee1634777673d2f712557d16da31534e608dd36a507be2912`. Go 1.26.11 holds
`lib/fips140/v1.26.0.zip` and no `v1.26.0-cd900eea.zip`. The project does not build with Go 1.26.12:
the build script accepts only the release in `signer/GO_VERSION`.

Go 1.27.4 and earlier do not hold the certified archive. Go 1.27.4 holds `lib/fips140/v1.26.0.zip`,
which has another digest, and a program that is built from it carries the line
`build GOFIPS140=v1.26.0`. The signer program does not accept that build setting, and the build
script refuses a Go that is not the pinned release.

## The module builds and the platforms of asclepius

Table 2, "Tested Module Identification", pages 9 and 10, lists a module binary `fips.o` for each of
these builds: darwin/arm64, freebsd/amd64, linux/amd64, linux/arm, linux/arm64, linux/mips64,
linux/ppc64le, linux/s390x, windows/amd64, windows/arm64. Each row says:

> Binary file compiled from the source in the v1.26.0-cd900eea.zip file

The table has no row for darwin/amd64.

The signer program supports three of these builds: `linux/amd64`, `linux/arm64` and `darwin/arm64`.
It refuses on another platform. The reasons differ:

- Intel Macs (darwin/amd64): the certificate lists no module build for them.
- Windows, FreeBSD and the other Linux architectures: the certificate lists a module build, but the
  asclepius project does not build or test the program there.

Examples of the operational environments of those three builds:

| Environment | Table | Page |
|---|---|---|
| Ubuntu 24.04 on ESXi 9.0, Dell PowerEdge R660, Intel Xeon Silver 4410Y | Table 3, tested | 16 |
| Alpine Linux 3.22 image on Podman 5, Intel Xeon Silver, AMD EPYC and Ampere Altra | Table 3, tested | 11 |
| Apple macOS 15, MacBook Air (M2, 2022), Apple M2 | Table 3, tested | 14 |
| Apple macOS 12, 13, 14, 15 and 26, Apple M series | Table 4, vendor-affirmed | 18 |
| Ubuntu 24.04, Ubuntu 26.04, Alpine Linux v3.22 (or later), Generic ARM64 / AMD64 platform | Table 4, vendor-affirmed | 23 |

Where the project builds and runs the program. The CI workflow names each image. It does not use a
label such as `ubuntu-latest`, which moves to a new image with no change in the repository.

| Platform | Image of the runner | Where the policy lists that environment |
|---|---|---|
| `linux/amd64` | `ubuntu-24.04` | Table 4, vendor-affirmed: "Ubuntu 24.04", "Generic ARM64 / AMD64 platform", page 23 |
| `linux/arm64` | `ubuntu-24.04-arm` | Table 4, vendor-affirmed: "Ubuntu 24.04", "Generic ARM64 / AMD64 platform", page 23 |
| `darwin/arm64` | `macos-15` | Table 4, vendor-affirmed: "Apple macOS 15", "Apple M series", page 18 |

The signer program for darwin/arm64 needs macOS 13 or later: Go 1.27 writes macOS 13.0 as the
minimum system into the program. So of the vendor-affirmed rows for macOS, the program runs on
macOS 13, 14, 15 and 26, and not on macOS 12. The wheel for that platform has the tag
`macosx_13_0_arm64`.

Table 3 has tested rows for Ubuntu 24.04 and for Apple macOS 15. Those rows name a hardware model
and, for Ubuntu, a hypervisor (ESXi 9.0). A hosted runner is not that hardware. So the rows of
Table 4 are the ones that fit a runner.

Tables 3 and 4 are the complete lists. Page 24, below Table 4:

> CMVP makes no statement as to the correct operation of the module or the security strengths of the generated keys when so ported if the specific operational environment is not listed on the validation certificate.

Note for asclepius: a certificate holds on a tested or vendor-affirmed operational environment.
asclepius does not examine your environment. The program checks its build and its platform. It does
not check the operating system version or the hardware. Compare your environment with Tables 3 and
4 of the policy.

## The algorithm

Table 6, "Approved Algorithms", page 29: ML-DSA KeyGen, ML-DSA SigGen and ML-DSA SigVer have the
algorithm certificate A8028, with the parameter set ML-DSA-65 and the signature interfaces
"external, internal". The standard is FIPS 204.

The signer program uses ML-DSA-65, the external interface, hedged signing and an empty context
string. Table 14, "Approved Services", page 60, lists "ML-DSA Hedged Sign" as an approved service.

Note for asclepius: CNSA 2.0 approves ML-DSA-87 only. This certificate lists ML-DSA-65. A statement
of asclepius is not a CNSA 2.0 signature, and an ML-DSA-87 signer would be outside this
certificate. See [cnsa-2.0-faq.md](cnsa-2.0-faq.md).

## What `fips140_enabled` means

Section 2.4, "Modes of Operation", page 24. Table 5 gives the status indicator of approved mode as
"ServiceIndicator() returns true". Then:

> The module provides both approved and non-approved modes of operation. The approved mode of operation is entered automatically upon invocation of an approved service and exited automatically upon invocation of a non-approved service.

So approved mode in the policy is a state of each service. The indicator `ServiceIndicator()` is
inside the module, and a program outside the Go standard library cannot call it.

The field `fips140_enabled` in the output of the signer program is the value of the Go function
`crypto/fips140.Enabled()`. That is what the program can measure. The value is true when the
program runs in FIPS 140-3 mode: the module does its integrity check and its self-tests, and the
standard library refuses a non-approved algorithm. The setting `GODEBUG=fips140=off` at run time
makes the value false. The package `crypto/mldsa` still signs in that state, so the program does
the check itself: when the value is false, it refuses each key operation.

`fips140_enabled` is not the service indicator of the policy. A true value, together with the
build check above, says that the program is a build of the certified archive and that FIPS 140-3
mode is on. The program uses approved services only: ML-DSA key generation, hedged signing and
signature verification.

## Values that the code takes from these documents

| Value | In the code | Source |
|---|---|---|
| `Go Cryptographic Module`, `v1.26.0` | `signer/constants.go` | The certificate. Table 2 of the policy. |
| `CMVP #5581` | `signer/constants.go` | The certificate |
| `v1.26.0-cd900eea` (the accepted build setting) | `signer/constants.go` | Policy, page 84 |
| `v1.26.0-cd900eea.zip` and its SHA-256 | `scripts/build-signer.sh` | Policy, page 83 |
| `GOFIPS140=v1.26.0` (the build variable) | `scripts/build-signer.sh` | Policy, page 83 |
| `linux/amd64`, `linux/arm64`, `darwin/arm64` | `signer/constants.go` | Policy, Table 2 |

## The development build

A build of the signer with the Go build tag `devmodule` is a development build, for the tests of
asclepius. It is built from the same source and the same certified archive as the release form,
with the same checks of the build script. It differs in one thing: its output says
`"release": false` and names no certificate. So the tool refuses it outside its test suite, and
`asc verify` does not accept its statements. This record makes no claim for that build. See
`signer/README.md`.
