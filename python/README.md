# asclepius

asclepius finds cryptography that a quantum computer can break. It reads the files of a project,
writes a Cryptographic Bill of Materials (CBOM), ranks the findings, and signs the result with
ML-DSA-65.

It is read-only, and it works with no network connection.

```
pip install "asclepius-scan[verify,certs]"
asc pq-scan .
asc pq-scan . --format cbom
asc attest . --secret k.sec --public k.pub
asc verify attestation.json --key k.pub --cbom attestation.cbom.json
asc migrate . --framework omb-m-26-15
```

The signer is `dilithium-py`, pure Python. It has no validation certificate, and its signing is not
constant-time. Sign on a trusted machine.

Status: beta. Licence: Apache-2.0. The full documentation is in the repository README.
