# asclepius and a post-quantum migration

A migration to post-quantum cryptography has the same steps in each organization. This page says
which steps asclepius does, and which steps it leaves to you.

NIST published the post-quantum standards in 2024: ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA
(FIPS 205). The federal dates for the migration are in [standards/](standards/README.md).

The first problem of each migration is the same: you cannot replace what you cannot find.

## The steps

| Step | What it means | asclepius |
|---|---|---|
| 1. Find | Find each use of classical public-key cryptography. | `asc pq-scan`: source, certificates and keys, keys inside other files, SSH and TLS settings, cloud and VPN settings, dependency manifests. |
| 2. Inventory | Keep a list that a tool can read. | `asc pq-scan --format cbom`: a CycloneDX Cryptographic Bill of Materials. `asc rollup` joins many results. |
| 3. Rank | Decide what to migrate first. | The exposure score. See below. |
| 4. Plan | Write the plan. | `asc migrate`, and `asc migrate --framework omb-m-26-15` for the federal plan format. |
| 5. Change | Replace the algorithms. | Not done by the tool. It writes example code for a hybrid wrapper. You make the change. |
| 6. Check | Show progress and stop a return of old algorithms. | `--baseline`, `--fail-on-vulnerable`, a policy file. The scan also reports cryptography that is already post-quantum. |
| 7. Prove | Keep evidence. | `asc attest`: a statement signed with ML-DSA-65 that seals the CBOM and states the scope. ML-DSA-65 is not a CNSA 2.0 parameter set. `--framework` adds the controls that an inventory is evidence for. |
| 8. Repeat | Run it on each change. | The GitHub Action, the pre-commit hook, `asc dashboard` and `asc tui`. |

## What a static scan cannot do

- It finds use that is visible in files. It does not see an algorithm that a program selects at run
  time.
- It does not look inside compiled programs or archives. It counts the archives and reports the count.
- It does not know what a server negotiates on the network.
- A pattern can match a comment or a document. Each finding has a confidence for that reason.
- It does not check if a program uses a validated module. It sees algorithm names only.

The README section [Limits](../README.md#limits) lists each limit of the tool.

Use the result as the first map of the work, together with review and with network observation.

## The exposure score

In plain words: the score says which finding to migrate first. Data that you encrypt today must stay
secret for some years, and you need some years to replace the algorithm. The score is the number of
years by which that point in time passes the federal migration deadline.

The deadline is a migration date for federal systems. It is not a date at which a quantum computer
exists. No recorded document states such a date, so the score is not a prediction.

- Key establishment: an adversary can record traffic now and decrypt it later ("harvest now, decrypt
  later"). The score is the length of that window past the deadline.
- Signature: a recorded signature cannot be decrypted later. For this role, `data_lifetime_years` is
  the time for which the signature must stay trustworthy, for example signed firmware.

Formula (Mosca's inequality), for each quantum-vulnerable finding and each dependency finding:

```
exposure_years = scan_year + data_lifetime_years + migration_years - horizon(role)
```

A positive value is the number of years past the federal migration deadline. A larger value is more
urgent.

| Input | Default | Source |
|---|---|---|
| `horizon` for key establishment | 2030 | OMB M-26-15 Phase 3. NIST IR 8547 page 13. See [standards/](standards/README.md). |
| `horizon` for digital signatures | 2031 | OMB M-26-15 Phase 4. NIST IR 8547 page 13. |
| `data_lifetime_years` | 10 | An assumption of the tool. Set your own value in the policy file. |
| `migration_years` | 5 | An assumption of the tool. Set your own value in the policy file. |

Role rules:

- Key establishment: DH, ECDH, X25519, SSH `KexAlgorithms`, TLS cipher suites and groups.
- Signature: DSA, ECDSA, Ed25519, SSH host and user key algorithms, JWT `RS*`/`ES*`/`PS*`, TLS
  signature algorithm lists.
- An algorithm with the two uses (RSA, generic elliptic-curve code) takes key establishment, the
  worse case. An algorithm with no known use is `unknown` and uses the horizon for key establishment.
- A weakened finding or a safe finding has no score.

Sort order: the higher score first. At equal score: key establishment, then unknown, then signature.

Example: a scan in 2026 with the defaults gives an X25519 key exchange `2026 + 10 + 5 - 2030 = +11`,
and an ECDSA signature `2026 + 10 + 5 - 2031 = +10`.

Policy file block:

```yaml
risk:
  data_lifetime_years: 25
  migration_years: 3
  horizon: {key_establishment: 2030, signature: 2031}
  overrides:
    - {path: "services/patient-records/**", data_lifetime_years: 30}
    - {category: "quantum-dependency", data_lifetime_years: 5}
```

The first override that matches a finding sets its data lifetime. A policy file with an error in this
block gives exit 2.

The score sorts the findings. It does not change `fail_on`, an exit code or `quantum_ready`. Each
output prints all inputs: JSON `risk_inputs`, the SARIF and CBOM properties, the attestation, the text
report and the migration plan.

## Targets

| Use | Classical | Target | Hybrid for the transition |
|---|---|---|---|
| Key establishment | RSA key transport, DH, ECDH, X25519 | ML-KEM-768 (FIPS 203) | X25519MLKEM768 |
| Digital signature | RSA, ECDSA, Ed25519, DSA | ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) | Sign with the two algorithms during the change |
| Symmetric encryption | AES-128, 3DES, RC4 | AES-256 | |
| Hash | MD5, SHA-1 | SHA-384, SHA-512 or SHA-3 | |

NIST IR 8547 gives the dates for the classical algorithms: deprecated after 2030, disallowed after
2035. OMB M-26-15 sets earlier dates for the most sensitive federal systems.

The plan that `asc migrate` writes names a public library for each language, for example the
`ml-kem` and `ml-dsa` crates for Rust and `liboqs` for Python.

The plan has one source. The tool builds it as data and writes it as `migration.json`. The document
`MIGRATION_PLAN.md` and the files in `scaffold/` are made from that data. A code sample is in
`migration.json` and in `scaffold/`, and the two copies are equal.

## What is not built

See [ROADMAP.md](ROADMAP.md).
