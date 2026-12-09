# asclepius

asclepius finds cryptography that a quantum computer can break. It reads the files of a project,
writes a Cryptographic Bill of Materials (CBOM), ranks the findings, and signs the result with
ML-DSA-65.

It is read-only, and it works with no network connection.

```
pip install "asclepius-scan[certs]"
asc pq-scan .
asc pq-scan . --format cbom
asc keygen --secret-out k.sec --public-out k.pub
asc attest . --secret k.sec --public k.pub
asc verify attestation.json --key k.pub --cbom attestation.cbom.json
asc migrate . --framework omb-m-26-15
```

asclepius signs and verifies with the Go Cryptographic Module v1.26.0 (FIPS 140-3 certificate #5581),
built from the certified source archive. The program refuses to work when FIPS 140-3 mode is off. A
certificate holds on a tested or vendor-affirmed operational environment. asclepius does not examine
your environment.

A signature proves that the files did not change. It does not prove that the scan is complete, and
it is not a CNSA 2.0 signature. Read the section "Limits" of the repository README before you rely
on a result.

The package has the signer program for Linux on x86-64, Linux on ARM64 and macOS 13 or later on
Apple silicon.
On another platform a scan works, and the signing commands give one line and exit 2.

Status: beta. Licence: Apache-2.0. The full documentation is in the repository README.
