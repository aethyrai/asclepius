# Security

## Reporting a vulnerability

Send a report to security@aethyrresearch.com. Do not open a public issue for a vulnerability.

Include:

1. The version (`asc --version`).
2. The command and a small input that shows the problem.
3. What you expected and what you got.

You get an answer in five working days. We publish a fix and then credit you, unless you ask us not
to.

These count as vulnerabilities:

- A scan that reports "clean" or signs `quantum_ready: true` when it must not.
- A rule pack, a settings file or a scanned file that makes the tool run code, write outside its
  output paths, or use the network.
- A signature that verifies for changed content.

## Trust model

asclepius reads untrusted input: the tree that it scans, and a custom rule pack.

| Property | How the tool holds it | Weakness class |
|---|---|---|
| Read-only | It does not change the scanned files. It writes its output files, at the paths that you name or at the documented default names, and private temporary directories that it removes. | |
| No network | No command opens a connection. The dashboard binds 127.0.0.1 only. | |
| Fail closed | A setup failure, a pack with no rules, a pattern that cannot run and an unknown framework give exit 2. An unknown algorithm name blocks a "ready" result. | CWE-636 |
| The scanned tree cannot supply the rules | A pack id resolves only through the pack directories, never through the working directory. | CWE-427 |
| A rule pack is data | YAML is parsed with a safe loader. A pattern that can cause catastrophic backtracking is rejected. | CWE-1333 |
| Honest coverage | Each result states what the scan did not cover, and each skipped file. | CWE-345 |
| Evidence is complete or absent | The attestation, its signature and the CBOM are written together or not at all. | |
| Key files | `asc keygen` writes the secret key with mode 0600 and does not overwrite a key file. | CWE-732 |
| The signer program is the shipped file | The tool asks two fixed places for the program and compares its SHA-256 with a digest inside the package before each run. It runs the bytes that it hashed. | CWE-426, CWE-427, CWE-367 |
| Output for a terminal | Control characters in file names and pack text are removed. | CWE-116 |

## What the tool does not protect against

The README section [Limits](README.md#limits) lists each limit of the tool in one place.

- **The owner of the tree.** A person who controls the scanned files can hide cryptography from a
  static scan, for example in an excluded directory or with a `pq-allow` comment. The signed
  coverage lists the excluded directories, each skipped file and each line where a `pq-allow` marker
  hides a finding. A signed attestation does not say "ready" while such a line exists.
- **The signing machine.** asclepius signs and verifies with the Go Cryptographic Module v1.26.0 (FIPS 140-3 certificate #5581),
  built from the certified source archive. The program refuses to work when FIPS 140-3 mode is off. A
  certificate holds on a tested or vendor-affirmed operational environment. asclepius does not examine
  your environment.
  The module block of a statement is the signer's own statement: a person who builds a changed
  signer can write the same text. Sign on a machine that you trust, with the signer program of a
  release, and verify that release with `SHA256SUMS` and `gh attestation verify`.
- **The key file.** The key file is yours to protect. The secret key is a 32-byte file with mode
  0600, and the tool does not read it: it gives its path to the signer program. The certificate
  gives no assurance for a key that is externally loaded, and each key that the program reads from
  a file is one. Make the key with `asc keygen`, keep it offline, and do not copy it to a shared
  machine. The test suite of asclepius uses throwaway keys that it makes for each run.
- **The release channel.** The bundled rule pack is not signed. Verify a release with `SHA256SUMS`
  and `gh attestation verify`. A custom pack can carry your own signature (`--require-signature`).
- **The tool's own report files.** The tool does not scan them. A file is accepted as a report only
  when each key and each text field has the exact form that this version writes, each path names a
  file in the scanned tree, and no key material is in it. Each skipped file is listed.

## Supported versions

| Version | Fixes |
|---|---|
| The newest release | Yes |
| An older release | No. Update to the newest release. |

## Response times

| Step | Time |
|---|---|
| First answer to a report | Five working days |
| A fix, or a plan with a date | After the first answer, as fast as the problem needs |
