# asclepius

asclepius finds cryptography that a quantum computer can break. It reads the files of a project,
lists what it finds, ranks the findings, and signs the result.

It has one job: post-quantum readiness. It works with no network connection, and it changes nothing
on the machine that it scans.

Status: beta, version 0.2.0. Licence: Apache-2.0.

## What it does

1. **Find.** `asc pq-scan` reads source code, certificates and keys, SSH and TLS settings files, and
   dependency manifests. It reports each use of RSA, elliptic-curve, Diffie-Hellman and DSA
   cryptography with its file and line.
2. **Inventory.** It writes a Cryptographic Bill of Materials (CBOM) in the CycloneDX format.
3. **Rank.** It gives each finding a score: years past the federal migration deadline.
4. **Plan.** `asc migrate` writes a migration plan. It can use the section order of OMB M-26-15.
5. **Prove.** `asc attest` signs a statement about the scan with ML-DSA-65 (NIST FIPS 204). The
   statement seals the CBOM and states what the scan did not cover.

## Install

```
pip install "asclepius-scan[certs]"
```

If the package is not on PyPI yet, install the wheel of your platform from a release, for example
on Linux on x86-64:

```
pip install "asclepius_scan-0.2.0-py3-none-manylinux2014_x86_64.musllinux_1_1_x86_64.whl[certs]"
```

A release has one wheel for each platform with a signer program, and each wheel holds that program.
pip and uv refuse a wheel of another platform.

- `certs` adds `cryptography`, which reads certificates and keys.
- The package holds the signer program `asclepius-signer`, which `asc keygen`, `asc sign`,
  `asc attest` and `asc verify` need. The package has a signer for three platforms: Linux on x86-64,
  Linux on ARM64, and macOS 13 or later on Apple silicon.
- No signer exists for Windows, for a Mac with an Intel processor, or for macOS 12 and earlier. An
  install from the source tree or from the source archive has none either. There, a scan works, and each command that signs or verifies gives one line
  and exit 2. A scan needs no signer.

For a machine with no network, use the single file `asclepius.pyz` from a release. It needs only
Python 3.9 or later:

```
python asclepius.pyz pq-scan .
```

To sign with the single file, put the signer program of your platform from the same release beside
it, for example `asclepius-signer-linux-amd64`, and run `chmod +x` on it. The tool compares the
program with a digest inside `asclepius.pyz` before each run.

## Scan a project

```
asc pq-scan .                          # a report for a person
asc pq-scan . --format json            # for a program
asc pq-scan . --format sarif           # for a code-scanning service
asc pq-scan . --format cbom            # the CycloneDX CBOM
asc pq-scan . --fail-on-vulnerable     # exit 1 when a quantum-vulnerable finding exists
```

Exit codes:

| Code | Meaning |
|---|---|
| 0 | No finding that the gate counts |
| 1 | A finding that the gate counts |
| 2 | The scan could not do its work, or could not certify its scope. This is never "clean". |

`--ast` reads Python files as syntax trees. It ignores comments and strings.

### What it reads

| Source | Examples |
|---|---|
| Source code | `rsa.generate_private_key(...)`, `ECDSA`, JWT `RS256`, PKCS#11 `CKM_RSA_PKCS` |
| Certificates and keys | `.pem`, `.crt`, `.key`, `.p12`, PGP key files, PKCS#7 files. The report gives the key type and size. |
| Keys inside other files | A private key in a `.env` file, a service-account JSON file, a Kubernetes Secret |
| SSH and TLS settings | `sshd_config`, nginx, Apache, HAProxy, OpenSSL, Dovecot, Postfix, and their templates |
| Cloud and VPN settings | AWS, Google and Azure key specifications, IPsec, OpenVPN, WireGuard |
| Dependency manifests | declared dependencies that bring classical cryptography, such as `paramiko` |

It also reports cryptography that is already post-quantum (ML-KEM, ML-DSA, SLH-DSA, hybrid key
exchange), so that you see progress.

## The settings reader

A settings file selects algorithms by name. The reader knows the directives, so it can tell a use
from a removal.

- `KexAlgorithms -diffie-hellman-group1-sha1` removes a name. It is not a finding.
- `ssl_ciphers HIGH:!aNULL;` uses the keyword `HIGH`. That keyword selects cipher suites with
  classical key exchange, so it is a finding.
- A name that the rule pack does not know is "unclassified". The report gives its file and line.
- A value that a template fills in, such as `{{ ciphers }}`, is reported as "templated".

An unclassified name, a templated value or a part of a settings file that the reader cannot parse
blocks a "ready" result. With `--fail-on-vulnerable` the exit code is then 2.

A directive that is absent gives no finding. A file scan does not know the defaults of the server.

## Risk ranking

Each quantum-vulnerable finding has a score:

```
exposure_years = scan_year + data_lifetime_years + migration_years - horizon(role)
```

A positive value is the number of years past the federal migration deadline.

- The horizon is 2030 for key establishment and 2031 for digital signatures. These dates are from
  OMB Memorandum M-26-15 and NIST IR 8547. See [docs/standards](docs/standards/README.md).
- `data_lifetime_years` (10) and `migration_years` (5) are assumptions of the tool. Set your own
  values in a policy file.
- The deadline is a migration date. It is not a date at which a quantum computer exists.
- The score sorts the findings. It does not change an exit code or the "ready" result.

Policy file (`.asclepius.yml`, or `--policy FILE`):

```yaml
fail_on: high
risk:
  data_lifetime_years: 25
  migration_years: 3
  overrides:
    - {path: "services/patient-records/**", data_lifetime_years: 30}
```

Each output states all inputs and the policy file that set them.

## Signed evidence

```
asc keygen --secret-out k.sec --public-out k.pub
asc attest . --secret k.sec --public k.pub --framework nist-800-53
asc verify attestation.json --key k.pub --cbom attestation.cbom.json
```

`asc attest` writes three files: `attestation.json`, `attestation.json.sig` and
`attestation.cbom.json`. The attestation holds the SHA-256 of the CBOM, so one signature covers the
two. `asc verify --cbom` fails when the CBOM does not match.

The attestation covers the same scope as `asc pq-scan`: source patterns, certificates and keys, SSH
and TLS settings, and declared dependencies. It states:

- the SHA-256 of the rule pack and of the scanned tree,
- `quantum_ready`: true only when no quantum-vulnerable finding exists, no part of the scope is
  unknown, and no `pq-allow` marker hides a finding,
- which library read the certificates and keys, or "not installed",
- each class that the scan does not cover: archive contents, compiled binaries, excluded
  directories, paths deeper than the depth limit, unreadable paths, dynamic or FFI crypto use.

`--framework` adds the controls that a cryptographic inventory is evidence for: `nist-800-53`,
`nist-800-171`, `cmmc`, `cnsa-2.0`, `omb-m-26-15`. Each control names its source document. A
control row is evidence. It is not an assessment of the control. See
[docs/standards](docs/standards/README.md).

For a statement, `asc verify` prints three things, each on its own: that the signature is valid, what the statement
says about its signer, and that the second is the signer's own statement. Exit 0: accepted. Exit 1:
not accepted. Exit 2: the tool cannot check.

### What the signature does and does not give you

asclepius signs and verifies with the Go Cryptographic Module v1.26.0 (FIPS 140-3 certificate #5581),
built from the certified source archive. The program refuses to work when FIPS 140-3 mode is off. A
certificate holds on a tested or vendor-affirmed operational environment. asclepius does not examine
your environment.

- **The signing module.** The signer is the program `asclepius-signer`. It makes the key, signs and
  verifies with ML-DSA-65 (FIPS 204). The record of the certificate is
  [docs/standards/cmvp-5581-go-cryptographic-module.md](docs/standards/cmvp-5581-go-cryptographic-module.md).
- **The statement names its module.** A statement has `schema_version` "3" and a block
  `signer.module`: the module, its version, its build, the certificate, the state of FIPS 140-3 mode,
  the program and the platform. The block is inside the signed bytes.
- **The block is the signer's own statement.** It stops an honest build without the certified
  module from a claim of the certificate. It does not stop a person who builds a changed signer that
  writes the same text: the key is theirs, and the signature verifies. The proof for a third party
  is the released program: its entry in `SHA256SUMS` and its build provenance.
- **Your environment.** Compare your operating system and hardware with the tables of the security
  policy. The record above says where they are.
- **A statement of an earlier format.** A statement of format "2" names no module. `asc verify`
  checks its signature, says that the signature is valid, and gives exit 1: the statement is not
  accepted.
- **Each other signed file.** `asc verify` accepts two kinds of file: a statement of this version,
  and a rule pack. A signed file that is neither gives exit 1, also when its signature is valid. So
  a statement with a changed field cannot pass as "some signed file".
- **A key of an earlier version.** A secret key file of an earlier version has 4,032 bytes. The tool
  refuses it: run `asc keygen` again. A public key and a signature keep their form, so an old public
  key still verifies an old signature of a rule pack.
- **A hardened machine.** On Linux the tool runs the signer from memory. On macOS, and on a Linux
  that forbids that, it runs a copy in a private temporary directory. If that directory is mounted
  `noexec`, the tool says so: set `TMPDIR` to a directory that allows programs to run.
- The signature shows that the files did not change after the signer made them. It does not show
  that the scan is complete. Read the coverage section of the attestation.
- The bundled rule pack is not signed. Verify the release with `SHA256SUMS` and
  `gh attestation verify`. The full line is
  `gh attestation verify asclepius.pyz --repo aethyrai/asclepius`.

## Migration plan

```
asc migrate . -o plan
asc migrate . -o plan --framework omb-m-26-15
```

The default plan lists each primitive family, most urgent first, with the post-quantum target, a
library for each language, and each location as a check box. It also writes example code for a
hybrid wrapper. The tool does not edit your source.

The tool builds the plan one time, as data, and writes three views of it:

| File | Contents |
|---|---|
| `migration.json` | The plan as data, for a program and for the dashboard. |
| `MIGRATION_PLAN.md` | The plan as a document. |
| `scaffold/` | The example code for each language, and the list of libraries to add. |

Each code sample and each line of advice comes from the tool, not from the scanned files.

With `--framework omb-m-26-15` the plan has the nine sections that OMB Memorandum M-26-15 requires,
in the order of the memorandum. The scan fills the sections that it has evidence for. Each other
section says "NOT FILLED BY THE SCAN".

## Dashboards

```
asc dashboard .      # a local web page on 127.0.0.1
asc dashboard . --build site    # write the page and its data to a directory
asc dashboard --serve site      # show that directory later: no scan, no file written
asc tui .            # the same views in a terminal
```

A built directory does not open from disk: the page is a set of JavaScript modules, and a browser
loads them only from a server. Open it with `asc dashboard --serve site`.

The dashboard page makes no network request. Its "Integrity check" panel shows the SHA-256 of the
attestation file, compares the CBOM and the counts, and compares `results.json` with the attestation.
It does not check the signature. Use `asc verify` for that.

## Container image

```
docker run --rm -v "$PWD:/scan:ro" ghcr.io/aethyrai/asclepius:0.2.0 pq-scan /scan
```

The image is for linux/amd64. It has the `certs` extra and the signer program of that platform, so
`asc keygen`, `asc attest` and `asc verify` work in it. It has no build-provenance attestation. The
wheels, the single file `asclepius.pyz` and the signer programs have one.

The single file `asclepius.pyz` has no certificate parser. It reports a key or a certificate without
its type and size, and the attestation states "certificate_parser: not installed".

## Use in CI

GitHub Actions:

```yaml
- uses: aethyrai/asclepius@v0.2.0
  with:
    args: pq-scan . --fail-on-vulnerable
```

Pin the Action to a release tag, or to the full commit SHA of a release tag. The Action then installs
the wheel of the runner's platform from that release. It checks the wheel against the `SHA256SUMS`
of the release and against the code that you pinned: each Python file must be the file of the
pinned code, and the signer program must have the digest that the pinned code records in
`signer/release-sha256.txt`. So a person who can replace a file of the release cannot give you
another program. That wheel holds the signer program, so the Action can sign on a Linux runner
(x86-64 or ARM64) and on a macOS runner with Apple silicon.

At a branch or a commit that is not a release, or on another runner, the Action installs the code
of that ref from source: it scans, and it does not sign. The log of the step says which.

The pre-commit hook (`.pre-commit-hooks.yaml`) installs the tool from the source tree, so it scans
and does not sign.

To accept the findings of today and block new ones:

```
asc pq-scan . --write-baseline asclepius-baseline.json
asc pq-scan . --baseline asclepius-baseline.json --fail-on-vulnerable
```

A line with the marker `pq-allow` is not reported as a finding. The scan lists each line where the
marker hides a finding, in each output and in the signed coverage. A signed attestation does not say
"ready" while such a line exists.

`asc attest` does not apply the ignore rules of a policy file. Signed evidence states each finding.

## Custom rule packs

A rule pack is a YAML file of patterns and name lists. It is data, and nothing in it runs. Start
from `TEMPLATE.yaml` in the package and read [docs/writing-packs.md](docs/writing-packs.md).

```
asc validate my-rules.yaml
asc pq-scan . --pack ./my-rules.yaml
```

A signature of a rule pack is the raw signature in `<pack>.sig`, with no statement around it. It
shows that the holder of the key signed the pack. It says nothing about the module that made it.

To accept a pack only with a valid signature:

```
asc sign my-rules.yaml --secret k.sec
asc pq-scan . --pack ./my-rules.yaml --require-signature --key k.pub
```

A pack that is not the bundled one is named in the output with its SHA-256. A pack with no rules,
or with a pattern that cannot run, gives exit 2.

## Limits

- This is a static scan of files. It finds use that is visible in text. It does not see
  cryptography that a program selects at run time, and it does not see inside a compiled binary or
  an archive.
- Patterns give false positives. A finding has a confidence: `high` for live code and parsed files,
  `low` for a match in a comment, a string of prose or a document.
- The tool ignores its own output files in a scanned tree (reports, the baseline, the dashboard
  build, the migration plan). It lists each skipped file. It accepts a report only when each path in
  it names a file in the scanned tree. A report that you copied from another machine or another
  folder is scanned as a normal file, and the words in it count as findings.
- Each JSON result has a `coverage` block: what the scan read, what it skipped and what it does not
  speak for. It is the same block as the signed attestation. The key `unreadable` lists each path
  that the scan could not read, up to 1,000 paths. A result file of an earlier build has a `scope`
  key in place of `coverage`: the tool does not accept it as its own output, and it scans the file.
- Only Python has a syntax-tree scan.
- A file with a name that ends in `.pack.sh` is not scanned.
- The tool is in beta. Report a wrong or missing finding as an issue.

## More

- [docs/PQ-MIGRATION-PLAN.md](docs/PQ-MIGRATION-PLAN.md): how the parts fit a migration.
- [docs/standards](docs/standards/README.md): the government documents behind each date and control.
- [docs/ROADMAP.md](docs/ROADMAP.md): what is not built.
- [SECURITY.md](SECURITY.md): the trust model and how to report a vulnerability.
- [CONTRIBUTING.md](CONTRIBUTING.md): how to add a rule.

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
