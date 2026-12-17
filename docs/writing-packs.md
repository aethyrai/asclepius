# Writing a rule pack

A rule pack is a YAML file that tells the scan what to look for. It is data. Nothing in it runs.

Start from `TEMPLATE.yaml` in the package (`python/src/asclepius/data/packs/TEMPLATE.yaml`).

## Check and use a pack

```
asc validate my-rules.yaml
asc pq-scan . --pack ./my-rules.yaml
```

Give the path with `./` or with the `.yaml` suffix. A bare word is a pack id, and the tool looks for
it only in its pack directories. The working directory is never searched, because the scanned tree
must not supply the rules.

A pack that is not the bundled one is named in the output with its SHA-256.

## The parts of a pack

```yaml
id: my-rules
name: My crypto rules
published: "2026-01-01"

crypto_indicators:          # patterns for source and text files
  - id: example
    name: Internal RSA wrapper (Shor-breakable)
    status: vulnerable      # vulnerable | weakened | safe
    advice: "replace with the ML-KEM wrapper"
    file_globs: ["*.py"]    # optional
    role: key-establishment # optional: signature | key-establishment
    patterns:
      - 'legacy_crypto\.rsa_encrypt\('

crypto_dependencies:        # names in dependency manifests
  - {name: example-lib, ecosystem: pypi, algorithms: [RSA]}

config_algorithms:          # names in SSH and TLS settings files
  ssh:
    vulnerable: ["example-kex@example.org"]
```

`role` says which use each pattern of the rule names. A signature has the later migration deadline
(2031) and the target ML-DSA. Key establishment has 2030 and the target ML-KEM. Leave `role` out when
the rule mixes the two uses: the exposure score then takes key establishment, the worse case.

## Rules for a pattern

1. Give the pattern context: a call, an assignment, a header. The pattern `RSA` also matches a
   sentence.
2. A pattern is matched one line at a time, without regard to case.
3. Do not put a quantifier on a group that has a quantifier or an alternation. `(a+)+` and `(a|b)*`
   can make a scan hang. `asc validate` rejects such a pattern and names the rule.
4. Avoid lookaround and backreferences. The optional Rust module cannot compile them, and the scan
   then uses the slower Python path for that rule.
5. Write a positive example and a negative example for each rule, and test them.

A pattern that cannot run makes the pack invalid. A scan with that pack gives exit 2. A rule is never
dropped without a message.

## Statuses

| Status | Meaning | Category of the finding |
|---|---|---|
| `vulnerable` | A quantum computer breaks it (RSA, ECC, DH, DSA). | `quantum-vulnerable` |
| `weakened` | Weak today or weakened by Grover (MD5, 3DES, AES-128). | `quantum-weakened` |
| `safe` | Post-quantum or hybrid. | `quantum-safe` |

For `config_algorithms` there are two more:

| Status | Meaning |
|---|---|
| `selector` | A keyword that selects a set of cipher suites, such as `HIGH`. Reported as vulnerable. |
| `neutral` | Known, and not a finding, such as `aes256-gcm@openssh.com`. |

Precedence for one name: `safe`, `vulnerable`, `weakened`, `selector`, `neutral`. A name that no list
matches is reported as unclassified, and it blocks a "ready" result. Add the name to a list.

## Sign a pack

```
asc keygen --secret-out k.sec --public-out k.pub
asc sign my-rules.yaml --secret k.sec
asc pq-scan . --pack ./my-rules.yaml --require-signature --key k.pub
```

With `--require-signature` a pack with no signature, or with a signature that does not verify, gives
exit 2.

## Confidence

The engine sets the confidence, not the pack. A match in a comment, in a string of prose, in a
document or in a test module of Rust is `low`. A low-confidence finding is reported, but it does not
fail a gate.

## Suppress one line

Add the comment `pq-allow` to the line, with a reason.
