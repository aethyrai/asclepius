# Changelog

## 0.3.0 (beta)

A minor release. It fixes findings that 0.2.1 missed or rated too low, and it adds new data and views
for a migration team: a certificate inventory, a kind of change on each finding, a status file, lock
files, a CNSA 2.0 reading and three dashboard views.

- **Outputs have new keys, and the statement format stays "3".** Each new key is an addition. A
  signed statement of 0.3.0 has the format "3", and the keys that `asc verify` reads do not change.
  Technical: `ownreports.py` holds the exact schema of each new key. The signer program is the
  program of 0.2.0, and `signer/release-sha256.txt` does not change.

- **Lock files show the crypto libraries that come in indirectly.** In 0.2.1 the scan read the
  manifests only, so `cryptography` that came in through `paramiko` was not in the CBOM.
  - The scan reads `package-lock.json` (versions 1 to 3), `poetry.lock`, `uv.lock`, `Cargo.lock` and
    `go.sum`. A crypto library in a lock file that no manifest of the same folder declares is a
    finding with `transitive: true`. Its text says so: "transitive: in poetry.lock, not declared in
    a manifest of this folder".
  - The CBOM lists it as a library with `asclepius:source` `lock-file` and `asclepius:transitive`.
    A direct and a transitive use of one library are two components.
  - It is not in the worklist of the migration plan: almost every Python project pulls in
    `cryptography`, and the team changes the direct dependency, not the indirect one.
  - A lock file that does not parse, or is nested too deeply, names nothing and does not stop the
    scan.

- **A status file keeps the decisions of the team.** The scan is stateless, so a team had no place
  to record that a finding is accepted, in progress or done, or who owns it.
  - Each finding has a `fingerprint` (JSON, and SARIF `partialFingerprints`): the rule text, the
    path relative to the scan root and the text of the line. A moved line, or a moved tree, keeps it.
  - `asc pq-scan --write-status FILE` adds each new finding as `open` and keeps each entry that is
    there. `--status FILE` (on `pq-scan` and `dashboard`) shows the state, owner and note of each
    finding, and a `tracking` block counts them, the "done" findings that the scan still finds, and
    the entries whose finding is gone.
  - A state never changes a gate or `quantum_ready`. Only `--status` loads the file: the scanned
    tree never supplies one. A malformed, missing or oversized file exits 2.
  - A report with states counts as the tool's own output only when the status file at its path,
    with its hash, gives the same entries.

- **`--profile cnsa-2.0`: a report-only reading against the CNSA 2.0 table.** On `pq-scan`,
  `attest`, `migrate` and `dashboard`. The tool reports ML-KEM-768 and ML-DSA-65 as quantum-safe,
  and CNSA 2.0 approves only ML-KEM-1024 and ML-DSA-87. A team that must meet CNSA 2.0 needs to see
  that difference.
  - Each finding gets a status: `approved`, `limited` (LMS or XMSS, for software and firmware
    signing only), `not-approved` or `unknown` (a use in code names no parameter set; the table
    does not name a hybrid group). JSON (`cnsa`), SARIF, the text report and the signed attestation
    carry it, with a count block (`profile`) that names its source.
  - The migration plan adds the CNSA 2.0 targets (ML-KEM-1024, ML-DSA-87, LMS or XMSS, AES-256,
    SHA-384 or SHA-512). The dashboard shows a profile card, each status and the targets.
  - Report only: the profile changes no category, exit code or `quantum_ready`. An unknown profile
    name is refused (exit 2).
  - The table is code that cites docs/standards/cnsa-2.0-faq.md, not rule-pack data: a custom pack
    must not be able to declare an algorithm CNSA-approved.
  - The profile states the four dates of the FAQ Ver. 2.2, page 17, quoted in the record: January
    1, 2027 (new acquisitions), December 31, 2030 (equipment that cannot support CNSA 2.0 phased
    out), December 31, 2031 (CNSA 2.0 mandated) and the 2035 goal. Ver. 2.2 has no date for each
    kind of equipment, so the profile states none.

- **Three new dashboard views for planning.**
  - **Certificates:** one card for each certificate, by fingerprint, from its inventory record. A
    classical certificate comes first, then the one that stays valid longest. A certificate that is
    valid after the signature deadline is marked.
  - **Deadlines:** by year, the scan year, the key-establishment and signature deadlines of the
    exposure score with the number of findings for each, and the expiry year of each classical
    certificate. A finding with no stated role has the key-establishment deadline, as in the
    score. The page shows no year when the scan states no risk inputs.
  - **Changes:** new, unchanged and fixed findings against a baseline file, and each new finding.
    `asc dashboard` has a new option, `--baseline FILE`. A missing baseline file is an error (exit
    2), not "every finding is new".

- **Each finding states the kind of work that removes it.** A team plans the work by kind: a setting
  ships with a deploy, a certificate needs a re-issue, code needs a release, a library needs an
  upgrade.
  - The JSON result and SARIF give each finding to fix a `fix_type`: `config` (change a setting),
    `reissue` (re-issue a certificate or key), `code` (change code) or `upgrade` (upgrade a
    library). It comes from what the scan saw (the category, the scan that found it and the kind of
    file), never from a guess at the code. A quantum-safe finding has none.
  - The migration plan counts the locations of each family by fix type (`fix_types`), and the
    Markdown plan has a "Work by kind of change" table.
  - The dashboard shows the fix type of each location, the counts in the plan, and the inventory
    record of each certificate in the detail panel.

- **Each certificate has an inventory record.** In 0.2.1 a certificate was a finding such as
  `X.509 certificate RSA-2048 — …`, and the CBOM grouped every RSA-2048 certificate in one asset. A
  team re-issues certificates one by one, so it needs to know which is which.
  - The JSON result gives each certificate finding a `certificate` record: `subject`, `issuer`,
    `serial` (hex), `not_before`, `not_after`, `key`, `signature_algorithm`, `self_signed` and
    `sha256` (the fingerprint). This applies to certificate files, PKCS#7 and PKCS#12 bundles, and
    certificates inside text files.
  - The CBOM has one `certificate` asset for each certificate, by fingerprint, with
    `certificateProperties` and a `subjectPublicKeyRef` to its key asset. The same certificate in
    two files is one asset with two occurrences.
  - A record holds text from the scanned tree. A report with a record counts as the tool's own
    output only when the file at the finding's location gives the same record again. A forged or
    out-of-date record makes the file an ordinary file, and the scan reads it.

- **The settings reader reads Envoy and Caddy.** In 0.2.1 a scan gave no settings finding for the TLS
  choices of either server, and the scope did not say so.
  - Envoy: `tls_params` in a YAML or JSON file (`ecdh_curves`, `cipher_suites`,
    `signature_algorithms`, `tls_minimum_protocol_version`, `tls_maximum_protocol_version`, and their
    camelCase JSON names). Each name gets the line where it is written.
  - Caddy: the `protocols`, `curves` and `ciphers` lines of a `tls { }` block in a Caddyfile, and
    `tls_connection_policies` in the JSON configuration. A `protocols` line outside a `tls` block
    names HTTP versions and is not read.
  - A maximum version below TLS 1.3 makes a hybrid group "cannot be negotiated", as for nginx.
  - A YAML file that does not parse is not read. A Helm template is disclosed as templated, any
    other file as skipped, and both block a readiness claim. A YAML alias is read once, so an alias
    bomb cannot hang the scan.

- **The dashboard is easier to read and act on.**
  - "Not quantum-ready" lists its reasons, with a link to the Shor-breakable list.
  - A card's target follows the use that the scan reported: ML-DSA (FIPS 204) for a signature,
    ML-KEM (FIPS 203) for key exchange, both for a mixed use. An old TLS version targets TLS 1.3, a
    weak MAC HMAC-SHA-256. The targets no longer name the parameter sets ML-KEM-1024 and ML-DSA-87.
  - A path is shown relative to the scanned folder (`java/Sign.java:1`). The full path stays in the
    tooltip.
  - The share says that it counts algorithms and leaves out dependencies, so "2 of 8" no longer
    disagrees with "9 primitives".
  - The Exposure and Findings columns no longer run together, and "no score" stays on one line.

- **The CBOM states the quantum level, the primitive and the parameter set.** In 0.2.1 a weakened
  asset (MD5, SHA-1, DES, RC4) had `nistQuantumSecurityLevel: 1`, the level of AES-128, and a
  post-quantum asset had no level.
  Technical: a Shor-breakable asset is level 0. A weakened asset is level 1 only for AES-128, and
  level 0 for a broken hash or cipher. A post-quantum asset takes the level of its parameter set
  (ML-KEM-768 is 3, ML-DSA-87 is 5) and states it in `parameterSetIdentifier`. `primitive`
  (`signature`, `key-agree`, `pke`, `kem`, `hash`, `mac`, `block-cipher`, `stream-cipher`) is given
  only when the findings settle it: the RSA rule that mixes signatures and key transport has none.

- **A post-quantum key or certificate counts as progress.** In 0.2.1 an ML-DSA or ML-KEM key,
  certificate or request gave no finding, so the inventory, the CBOM and the dashboard share never
  counted the keys that a team had already migrated. It is now a quantum-safe finding that names the
  parameter set, such as `X.509 certificate ML-DSA-65 — post-quantum (FIPS 204)`. A quantum-safe
  finding never blocks readiness and never fails a gate.

- **The exposure role comes from the use that the scan saw.** In 0.2.1
  `Signature.getInstance("SHA256withRSA")` and an Ed25519 key generator got the key-establishment
  deadline (2030), because one rule held both signatures and key exchange. They now get the signature
  deadline (2031) and the target ML-DSA. A key agreement (X25519, ECDH, DH) keeps 2030 and ML-KEM.
  Technical: a pack rule has an optional `role` (`signature` or `key-establishment`), and the
  finding carries it on the pattern, native and syntax-tree paths. Three rules are split by use:
  `rsa-signature`, `ecdsa` and `eddsa`. The `curve25519` rule is now X25519 and X448 only.
  **Check your policy file:** an ignore rule that matches the old text of these rules
  ("Curve25519 family — …", "Elliptic-curve crypto (ECDSA/ECDH/EC …") no longer matches.
- **A long-lived certificate is not called "harvest-now-decrypt-later".** That attack is on recorded
  encrypted data. A certificate valid past 2030 now says "still trusted after the migration
  deadline": a long-lived key is a forgery risk while it is trusted.

- **More classical cryptography is found.** Each line below gave no finding in 0.2.1.
  - pycryptodome: `from Crypto.PublicKey import RSA`, `RSA.import_key`, `PKCS1_OAEP`, `pkcs1_15`,
    `DSA`, `DSS.new`, `ECC.generate`. Java `KeyAgreement.getInstance("XDH")`.
  - Infrastructure as code: Terraform `tls_private_key` (`algorithm = "RSA"`, `"ECDSA"`), AWS ACM
    `key_algorithm = "RSA_2048"`, cert-manager `privateKey.algorithm`, AWS load-balancer TLS policies
    (a `-PQ-` policy is quantum-safe), an old `min_tls_version` (weakened).
  - TLS settings in source code: Go `tls.CurveP256`, IANA suite names (`TLS_ECDHE_RSA_WITH_…`) and
    OpenSSL suite names (`ECDHE-RSA-…`) in Go, Java, .NET and Python. Before, only the AES-128 part of
    such a name was reported.
  - DNSSEC keys: `DNSKEY` records, `dnssec-keygen -a`, BIND `.private` files, Knot policies.
  - Code and firmware signing: `cosign`, `signtool`, `codesign`, `sbsign`, `pesign`, `osslsigncode`,
    `jarsigner`, `apksigner`, kernel `sign-file`, `minisign`, `signify`. CNSA 2.0 approves LMS or
    XMSS for firmware and software signing, and ML-DSA-87 for any signature.
  - LMS, HSS and XMSS (NIST SP 800-208) are post-quantum signatures, and count as progress.
  - Dependencies: `composer.json` is read (phpseclib, firebase/php-jwt, lcobucci/jwt,
    web-token/jwt-framework). A Go module with a major version suffix (`…/jwt/v5`) matches its pack
    entry. New entries: ssh2 (npm), golang-jwt and go-jose (Go), nimbus-jose-jwt and jjwt-impl (Maven).

- **Infrastructure as code is live use, not a mention.** In 0.2.1 a Terraform file was `data` and a
  Kubernetes manifest was `config`, so the dashboard hid them as "mentions in documents, tests and
  configuration", and the migration plan left them out.
  Technical: the relevance tier `infra` is actionable. It covers `.tf`, `.tfvars`, `.tfstate`,
  `.hcl`, `.bicep`, `.pp`, `.sls`, `.nomad`, `.jsonnet`, `Dockerfile`, compose files, Helm and
  Kustomize files, and a YAML or JSON file under a folder such as `k8s/`, `deploy/`, `charts/`,
  `ansible/`, `terraform/` or `cloudformation/`. Under `docs/` or `examples/` it stays a mention.
  The dashboard mirror of the rule reads a table that the Python test reads too, so the two agree.

- **An undersized classical key is quantum-vulnerable.** In 0.2.1 an RSA-1024, DSA-1024, DH-512 or
  secp192r1 key was "weakened". Then `--fail-on-vulnerable` passed, and `asc attest` signed
  `quantum_ready: true` for a tree with that key. Shor's algorithm breaks these keys at every size.
  The small size makes them weak today as well.
  Technical: `_classify_public_key` gives the status `undersized`, and the finding is
  `quantum-vulnerable` with the words "Shor-breakable, and undersized". A test attests a tree with
  one RSA-1024 key and expects `quantum_ready: false`.
- **Key material that the scan cannot open is quantum-vulnerable, with low confidence.** A Java
  keystore (JKS, BKS), an encrypted PKCS#12 file and an opaque PKCS#7 file were "weakened", so a tree
  with only such a file was attested as ready. They now have the rule of an unparsed PEM private key:
  treat the key as classical.
- **A post-quantum TLS group needs TLS 1.3.** In 0.2.1, `ssl_protocols TLSv1.2;` with
  `ssl_ecdh_curve X25519MLKEM768;` gave a quantum-safe finding, but ML-KEM groups and ML-DSA
  signature schemes exist in TLS 1.3 only. The server cannot negotiate them.
  Technical: when a protocol directive in the same file leaves out TLS 1.3 (nginx `ssl_protocols`,
  Apache `SSLProtocol`, OpenSSL `MaxProtocol`, HAProxy `ssl-max-ver`, `force-tlsv12` and `no-tlsv13`,
  Postfix `*_tls_protocols`), each post-quantum TLS name of the file is quantum-vulnerable. Its detail
  says "cannot be negotiated: TLS 1.3 is not enabled" and names the protocol directive and its line.
  The rule is per file: a file scan does not know which server block a client reaches.
- **The Postfix group list is read.** `tls_eecdh_auto_curves` and other `*tls*_curves` settings give
  one finding for each group.
- **A settings directive after a block brace is read.** In 0.2.1,
  `server { ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384; }` on one line gave no finding and no scope
  entry: the reader saw one statement that started with `server`. The same happened to a directive
  after another directive on the same line (`listen 443 ssl; ssl_ciphers …;`).
  Technical: in a TLS settings file a block brace splits a line into statements, and a line splits at
  each `;` when one of its parts is an nginx `ssl_*` directive. A brace inside a template or a variable
  (`{{ x }}`, `{% x %}`, `${X}`, `%{X}`, `<% x %>`) stays in the value, and Apache `%{X}` counts as a
  template.
- **The Java security properties file is read.** In 0.2.1, `jdk.tls.disabledAlgorithms=SSLv3, RC4`
  in `java.security` gave a finding for RC4, but the line turns RC4 off.
  Technical: the settings reader reads `java.security` and `*.security`. A disabled or legacy list
  (`jdk.tls.disabledAlgorithms`, `jdk.certpath.disabledAlgorithms`, `jdk.jar.disabledAlgorithms`,
  `jdk.tls.legacyAlgorithms`) gives no finding, and a source pattern does not flag its lines.
  `jdk.tls.namedGroups`, `jdk.tls.client.protocols`, `jdk.tls.server.protocols` and the two
  `cipherSuites` properties give one finding for each name.
- **IANA TLS 1.2 suite names are classified.** `TLS_ECDHE_*`, `TLS_DHE_*`, `TLS_RSA_*`, `TLS_ECDH_*`,
  `TLS_DH_*` and `TLS_SRP_*` are quantum-vulnerable in a settings file. They were unclassified.


## 0.2.1 (beta)

A fix of the documentation. The code of the tool and the signer program do not change.

- **The Quick start on the PyPI page makes the keys before it uses them.** In 0.2.0, it ran
  `asc attest` with no `asc keygen` line, and the command stopped with
  `cannot read --public key k.pub`.
  Technical: `python/README.md` has the line `asc keygen --secret-out k.sec --public-out k.pub`. A
  test reads each Markdown file of the tree and fails when an `asc` line reads a key file that no
  earlier line of the document makes.
- **The signer program is the program of 0.2.0.** It reports the version `asclepius-signer 0.2.0`,
  and its SHA-256 digests in `signer/release-sha256.txt` do not change.

## 0.2.0 (beta)

The first public release. asclepius has one job: post-quantum readiness.

- **A scan for quantum-vulnerable cryptography.** Source code, certificates and keys, keys inside
  other files, SSH and TLS settings, cloud and VPN settings, and dependency manifests.
  Technical: `asc pq-scan`, with text, JSON, SARIF and CycloneDX CBOM output. Exit codes 0, 1 and 2.
  A public key or a certificate request in a text file, and a `.csr` file, give their key type and
  size. A Diffie-Hellman public key gives `DH-<size>`. A post-quantum (ML-DSA or ML-KEM) key,
  certificate or request gives no finding. A key of another type that no rule names stays a
  low-confidence finding. A constant name such as `PKCS_ECDSA_P256_SHA256`,
  `RSA_PKCS1_2048_8192_SHA256` or `RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS` (Rust ring, rcgen,
  rustls-webpki) is found. A key type
  has one rule for each source: Vault PKI (`key_type = "ec"`), Azure (`key_type = "EC"`), Bicep
  (`azure-key-vault-bicep`) and a JWK in JavaScript or TypeScript (`jwk-js`).
- **A reader for SSH and TLS settings.** It knows the directives, so a removal is not a finding and a
  keyword such as `HIGH` is one.
  Technical: `configscan.py`, the pack table `config_algorithms`. An unclassified name or a templated
  value blocks `quantum_ready`.
- **Each result states what the scan covered.** The list of what the scan read, skipped and does not
  speak for is the same in a scan result and in the signed attestation.
  Technical: the key `coverage` in each JSON result, from one builder. The key `unreadable` lists
  each path that the scan could not read (at most 1,000, with `unreadable_truncated`). A result is not
  clean when a path is unreadable or a settings name is not classified, from each command.
  Each result names its rule file and the hash of that file (`pack_file`, `pack_sha256`), so a reader
  can compare the hash with the one in the attestation. The key `ast_scan` is true for a result of
  `pq-scan --ast`. It is false for each other result: the dashboard, the terminal dashboard and the
  attestation do not run the syntax-tree scan, so the findings of an `--ast` result can differ from
  theirs.
- **An inventory that states its source.** Each algorithm in the CBOM lists the full text of its
  findings, so "private key" can be told from a key that the tool parsed.
  Technical: the component property `asclepius:detail`, at most five for one component. The property
  `asclepius:details-omitted` gives the count of the ones that are not listed.
- **A ranking of findings.** Each finding has a score: years past the federal migration deadline.
  Technical: `risk.py`, `exposure` in each output, `risk_inputs`, the policy block `risk:`.
- **A migration plan.** Also in the format of OMB Memorandum M-26-15.
  Technical: `asc migrate`, `asc migrate --framework omb-m-26-15`. The plan is built one time as
  data: `migration.json`, `MIGRATION_PLAN.md` and `scaffold/` are three views of it. A location in the
  plan is high confidence. A low-confidence match is a mention.
- **Signed evidence.** One signature covers the statement and the inventory.
  Technical: `asc attest` and `asc verify --cbom`, ML-DSA-65 (FIPS 204), attestation `schema_version`
  "3" with `cbom.sha256`, `pack.sha256`, `coverage` and `signer.module`.
- **A signer on a FIPS 140-3 validated module.** The program `asclepius-signer` makes keys, signs
  and verifies with the Go Cryptographic Module v1.26.0 (CMVP #5581). It refuses to work unless it is
  a build of the certified source archive and FIPS 140-3 mode is on. A statement names its module
  inside the signed bytes, and `asc verify` accepts no other statement.
  Technical: `signer/`, `scripts/build-signer.sh`, `signing.py`, `_signerexec.py`,
  `docs/standards/cmvp-5581-go-cryptographic-module.md`. Platforms: linux/amd64, linux/arm64,
  darwin/arm64. The tool finds the program in two fixed places, compares its SHA-256 with a digest
  inside the package, and runs the bytes that it hashed.
- **A release for each platform.** A wheel for each platform holds the signer program of that
  platform. The single file `asclepius.pyz` finds the program of its platform beside it and checks it
  against a digest inside the archive. The container image holds the program and signs.
  Technical: `scripts/build-wheel.sh`, `scripts/retag-wheel.py`, `scripts/release-gate.py`,
  `scripts/action-install.sh`, `signer/release-sha256.txt`. Tags `manylinux2014` and `musllinux_1_1`
  for Linux on x86-64 and ARM64, `macosx_13_0_arm64` for macOS. No wheel has the tag `py3-none-any`.
- **Changes for a user of an earlier build.** A secret key file of an earlier build has 4,032 bytes:
  the tool refuses it, and you run `asc keygen` again. A public key and a signature keep their form.
  A statement of format "1" or "2" is not accepted by `asc verify`, and a signed file that is not a
  statement and not a rule pack is not accepted either. The extra `verify` is removed:
  no command needs `dilithium-py`, and the project no longer uses that library. The tests compare
  the signer program with a second implementation, the `cryptography` library.
  `asc dashboard --build` with a key writes no file when the signature fails.
- **Control lists from primary documents.** NIST SP 800-53, NIST SP 800-171, CMMC, CNSA 2.0 and OMB
  M-26-15, each with its source.
  Technical: `frameworks.py`, `docs/standards/`.
- **A dashboard in the browser and in the terminal.**
  Technical: `asc dashboard`, `asc tui`. No network request. `asc dashboard --build DIR` writes the
  page and its data, and `asc dashboard --serve DIR` shows that directory later with no scan. The
  server answers on the loopback address only, serves a fixed list of files, and sends a
  Content-Security-Policy that stops each request to another origin.
- **It fails closed.** A wrong pack, an empty pack, a pattern that cannot run and an unknown name in a
  settings file do not give a clean result.
  Technical: exit 2. A pack id resolves only through the pack directories (CWE-427).

Note for a user of an earlier private build: the rules "SSH classical key exchange / host keys
(config)" and "TLS classical key exchange (config)" are replaced by the settings reader. A policy file
that ignores a finding by that text no longer matches. The new findings read
`SSH: <name> in <directive>` and `TLS: <name> in <directive>`. A JSON result has the key
`coverage` in place of `scope`, and the settings counts are in `coverage.settings`.
