# asclepius

asclepius finds cryptography that a quantum computer can break. It reads the files of a project,
lists what it finds, ranks the findings, and signs the result.

It has one job: post-quantum readiness. It works with no network connection, and it changes nothing
on the machine that it scans.

Status: beta, version 0.3.0. Licence: Apache-2.0.

Read [Limits](#limits) before you rely on a result.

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

For a machine with no network connection, download the files on a machine with one. Get the wheel
of your platform from the GitHub Release, and check it with `SHA256SUMS`. Get its dependencies with
`pip download`. Then install the wheel, for example on Linux on x86-64:

```
pip install "asclepius_scan-0.3.0-py3-none-manylinux2014_x86_64.musllinux_1_1_x86_64.whl[certs]"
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
| SSH and TLS settings | `sshd_config`, nginx, Apache, HAProxy, OpenSSL, Dovecot, Postfix, `java.security`, Envoy `tls_params` (YAML or JSON), Caddy (`Caddyfile` `tls` block or JSON), and their templates |
| Cloud and VPN settings | AWS, Google and Azure key specifications, IPsec, OpenVPN, WireGuard |
| Dependency manifests | declared dependencies that bring classical cryptography, such as `paramiko` |
| Lock files | `package-lock.json`, `poetry.lock`, `uv.lock`, `Cargo.lock`, `go.sum`: a crypto library that comes in through another library, marked `transitive` in the inventory and the CBOM, and kept out of the migration plan's worklist |
| Infrastructure as code | Terraform `tls_private_key`, AWS ACM key algorithms and load-balancer TLS policies, cert-manager `privateKey.algorithm` |
| Code and firmware signing | `cosign`, `signtool`, `codesign`, `sbsign`, `osslsigncode`, `jarsigner`, `apksigner`, kernel `sign-file`, `minisign`, `signify` |
| DNSSEC | `DNSKEY` records, `dnssec-keygen -a`, BIND `.private` key files, Knot `algorithm:` |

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

A post-quantum TLS group (such as `X25519MLKEM768`) or signature scheme (ML-DSA) exists in TLS 1.3
only. When a protocol directive in the same file leaves out TLS 1.3, such as `ssl_protocols TLSv1.2;`,
the server cannot negotiate it. The name is then quantum-vulnerable, and the report gives the line of the
protocol directive.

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

`--profile cnsa-2.0` (on `pq-scan`, `attest`, `migrate` and `dashboard`) also reads each finding
against the CNSA 2.0 algorithm table: approved (ML-KEM-1024, ML-DSA-87), approved for software and
firmware signing only (LMS, XMSS), not approved (every classical algorithm, ML-KEM-768, ML-DSA-65,
SLH-DSA), or not settled by the scan (a use in code names no parameter set; a hybrid group). It is
report only: it changes no category, exit code or `quantum_ready`. It states the four CNSA 2.0 dates
of the FAQ Ver. 2.2 (page 17): new acquisitions from January 1, 2027; equipment that cannot support
CNSA 2.0 phased out by December 31, 2030; CNSA 2.0 mandated by December 31, 2031; the 2035 goal.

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

The plan lists a finding as a location only when it is high confidence and it is in source code, a
key or certificate file, or a settings file. A low-confidence match, a document, a test and a data
file are mentions: the plan gives their count, not a check box. In a review on 2026-12-08, 88 of 88
low-confidence matches in source code were comments or prose.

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
asc dashboard . --baseline asclepius-baseline.json   # the Changes view: new, unchanged, fixed
asc tui .            # the main views in a terminal
```

A built directory does not open from disk: the page is a set of JavaScript modules, and a browser
loads them only from a server. Open it with `asc dashboard --serve site`.

The dashboard page makes no network request. Its "Integrity check" panel shows the SHA-256 of the
attestation file, compares the CBOM and the counts, and compares `results.json` with the attestation.
It does not check the signature. Use `asc verify` for that.

## Container image

```
docker run --rm -v "$PWD:/scan:ro" ghcr.io/aethyrai/asclepius:0.3.0 pq-scan /scan
```

The image is for linux/amd64. It has the `certs` extra and the signer program of that platform, so
`asc keygen`, `asc attest` and `asc verify` work in it. It has no build-provenance attestation. The
wheels, the single file `asclepius.pyz` and the signer programs have one.

The single file `asclepius.pyz` has no certificate parser. It reports a key or a certificate without
its type and size, and the attestation states "certificate_parser: not installed".

## Use in CI

GitHub Actions:

```yaml
- uses: aethyrai/asclepius@v0.3.0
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

To record a decision for each finding (open, accepted, in progress, done) with an owner and a note:

```
asc pq-scan . --write-status asclepius-status.yml    # adds each new finding as `open`
asc pq-scan . --status asclepius-status.yml          # shows each state; also on `asc dashboard`
```

An entry names a finding by its fingerprint: the rule text, the path relative to the scan root and
the text of the line. A moved line keeps its entry. A state never changes a gate or `quantum_ready`:
"accepted" is a decision, not a fix. Only `--status` loads the file: the scanned tree never supplies
one. A malformed file exits 2. SARIF carries the fingerprint in `partialFingerprints`.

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

Read this section before you rely on a result. It puts each limit of the tool in one place. The
sections above give the details.

### What "validated" means here

"Validated" is a property of one module in one configuration. It is not a property of asclepius, of
its output or of your machine.

The Go Cryptographic Module v1.26.0 holds FIPS 140-3 certificate #5581. The certificate holds only
when all four conditions are true:

1. **The module.** The code is the certified source archive `v1.26.0-cd900eea`, unmodified. Another
   build of v1.26.0, with another digest, is not covered. Go releases before 1.26.12 and 1.27.5
   carry such a build.
2. **The build.** The program is built with `GOFIPS140=v1.26.0`, and `go version -m` shows
   `build GOFIPS140=v1.26.0-cd900eea`.
3. **The mode.** FIPS 140-3 mode is on when the program runs.
4. **The environment.** Your operating system and your hardware match a tested or vendor-affirmed
   operational environment in the security policy of the certificate.

The signer program checks conditions 1 to 3, and its platform, before each key operation. When one
check fails, it refuses. It does not check condition 4: it reads no operating system version and no
hardware. For that reason, nothing that asclepius writes says that your machine runs a validated
module, and its output is no basis for that claim. Compare your environment with the tables that
[the record of the certificate](docs/standards/cmvp-5581-go-cryptographic-module.md) names.

### What a signature proves, and what it does not

A valid signature proves one thing: the signed files did not change after the holder of the secret
key signed them.

It does not prove these things:

- **That the scan is complete.** The coverage block of the statement says what the scan did not
  read. Read it.
- **That the module block is true.** The block is the signer's own statement. A person who builds a
  changed signer can write the same text, and the signature still verifies. The proof for a third
  party is the released program: its entry in `SHA256SUMS` and its build provenance.
- **That the key had the protection of the certificate.** `asc keygen` makes the key inside the
  module. Then the key is a file. The signer reads the secret key from that file for each signature.
  The security policy gives no assurance for key material that the program loads from outside the
  module. So each signature of asclepius uses a key that the certificate does not cover. The
  protection of the key file is yours: see [SECURITY.md](SECURITY.md).
- **That the signature meets CNSA 2.0.** The signer uses ML-DSA-65. CNSA 2.0 approves ML-DSA-87
  only, for national security systems
  ([the FAQ record](docs/standards/cnsa-2.0-faq.md)). A statement of asclepius is not a CNSA 2.0
  signature. The tool has no other parameter set. The record of the certificate lists ML-DSA-65 as
  the parameter set of A8028, so an ML-DSA-87 signer would be outside this certificate.
- **That the rule pack is genuine.** The bundled rule pack is not signed. Verify the release with
  `SHA256SUMS` and `gh attestation verify`.

### When the tool refuses

A refusal gives one line and an exit code. The tool never falls back to another signer, and it never
writes part of the evidence.

| Condition | Result |
|---|---|
| No signer program: Windows, a Mac with an Intel processor, an install from the source tree | `keygen`, `sign`, `attest`, `verify` and `--require-signature` give exit 2. A scan works. |
| The signer file does not have the digest inside the package | Exit 2. The tool does not run it. |
| The signer is not a build of the certified archive, the module version differs, FIPS 140-3 mode is off, or the platform is not Linux x86-64, Linux ARM64 or macOS on Apple silicon | Exit 2. |
| A development build of the signer | Refused, unless the test suite set `ASCLEPIUS_DEV_SIGNER=1`. |
| The private temporary directory is mounted `noexec` and the system cannot run the signer from memory | Exit 2, with the instruction to set `TMPDIR`. |
| A secret key file of an earlier version (4,032 bytes) | Exit 2. Run `asc keygen` again. |
| `asc verify` reads a statement that names no module, a statement from a development build, or a signed file that is not a statement or a rule pack | Exit 1: not accepted, also when the signature is valid. |
| The scan cannot read part of its scope, or cannot certify it | With `--fail-on-vulnerable`: exit 2. Without a gate: exit 0 and a warning. Never "clean": a scan result has `clean` false, and an attestation has `quantum_ready` false. |

### What the scan cannot see

- This is a static scan of files. It finds use that is visible in text. It does not see
  cryptography that a program selects at run time, and it does not see inside a compiled binary or
  an archive. It does not watch network traffic or a running process.
- A directive that is absent gives no finding. A file scan does not know the defaults of a server.
- Only Python has a syntax-tree scan. The other languages use patterns.
- Patterns give false positives. A finding has a confidence: `high` for live code and parsed files,
  `low` for a match in a comment, a string of prose or a document.
- **Measured precision.** On 2026-12-08 the maintainers scanned 35 of their own repositories with
  this version and reviewed each worklist finding against its source line. AI review agents
  made the labels, and a maintainer has not checked each label. Of 145 high-confidence findings, 106
  were real (73 percent). By kind: certificates, keys and requests 38 of 38, settings 11 of 11,
  source code 57 of 96 (59 percent). Of 89 low-confidence findings, 1 was real, a key file. The
  false findings in source code were comments, docstrings, message strings, test code and dead
  code. Two judgement calls change the high-confidence figure. If dead code counts as real, it
  is 81 percent. If repeated findings on one line count once, it is 71.5 percent. No
  measurement exists on code of other organizations.
- **Large trees.** A working tree with build output and model files can take longer than a CI
  job allows. On 2026-12-08 a 57 GB working tree did not finish in 5 minutes. Its committed
  source (153 MB) took 113 seconds. Exclude build output, or scan an export of the committed
  source.
- The tool ignores its own output files in a scanned tree (reports, the baseline, the dashboard
  build, the migration plan). It lists each skipped file. It accepts a report only when each path in
  it names a file in the scanned tree. A report that you copied from another machine or another
  folder is scanned as a normal file, and the words in it count as findings.
- Each JSON result has a `coverage` block: what the scan read, what it skipped and what it does not
  speak for. It is the same block as the signed attestation. The key `unreadable` lists each path
  that the scan could not read, up to 1,000 paths. A result file of an earlier build has a `scope`
  key in place of `coverage`: the tool does not accept it as its own output, and it scans the file.
- A file with a name that ends in `.pack.sh` is not scanned.

### What the output is not

- **Not an assessment.** A `--framework` row says that an inventory is evidence for a control. It
  does not say that the control is met.
- **Not a check of your modules.** The scan finds algorithms. It does not check if your code uses
  a validated module. "Use validated cryptography" needs a certificate that the scan cannot see.
- **Not a CNSA 2.0 result.** The tool counts ML-KEM-768, ML-DSA-65, SLH-DSA and hybrid key exchange
  as quantum-safe. CNSA 2.0 does not approve those parameter sets.
- **Not "ready" outside the scope.** `quantum_ready: true` speaks for the covered scope only.
- **Not a date for a quantum computer.** The risk score uses migration deadlines and two assumptions
  of the tool (10 years of data lifetime, 5 years of migration).

The tool is in beta. Report a wrong or missing finding as an issue.

## More

- [docs/PQ-MIGRATION-PLAN.md](docs/PQ-MIGRATION-PLAN.md): how the parts fit a migration.
- [docs/standards](docs/standards/README.md): the government documents behind each date and control.
- [docs/ROADMAP.md](docs/ROADMAP.md): what is not built.
- [SECURITY.md](SECURITY.md): the trust model and how to report a vulnerability.
- [CONTRIBUTING.md](CONTRIBUTING.md): how to add a rule.

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
