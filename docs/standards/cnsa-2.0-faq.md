# NSA CNSA 2.0 FAQ

| Field | Value |
|---|---|
| Title | Commercial National Security Algorithm Suite 2.0 and Quantum Computing Frequently Asked Questions |
| Publisher | National Security Agency, Cybersecurity Information Sheet |
| Version | Ver. 2.2, October 2026 (footer: U/OO/6072712-26, PP-26-3194) |
| URL | https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF (NSA replaces the file at this address. The SHA-256 and the footer identify the version.) |
| Retrieved | 2026-10-20, by the maintainer with a browser. The site refuses an automated download. |
| SHA-256 of the PDF | `bc430341c4ae2ca9af723dc4425a05f2d6dfc8e401bf36c3827e17b01362c60d` |
| Length | 31 pages |

An older document exists: the advisory "Announcing the Commercial National Security Algorithm Suite 2.0"
(PP-22-1338, September 2022, Ver. 1.0, SHA-256
`5abe0a74a66d146b6e617ffad981ecf35bd608714aa8d1441c8f444e9c322c55`). It names CRYSTALS-Kyber and
CRYSTALS-Dilithium with "Level V parameters". It does not name ML-KEM-1024 or ML-DSA-87. asclepius
uses the FAQ Ver. 2.2 for the algorithm names.

## What CNSA 2.0 is

> CNSA 2.0 is the suite of QR algorithms approved for NSS use.

Page 7. "NSS" is national security systems. "QR" is quantum-resistant.

## The algorithm table

Table "Commercial National Security Algorithm Suite 2.0", pages 7 and 8.

| Algorithm | Function | Specification | Parameters |
|---|---|---|---|
| Advanced Encryption Standard (AES) | Symmetric block cipher for information protection | FIPS PUB 197 | Use 256-bit keys for all classification levels. |
| ML-KEM (previously CRYSTALS-Kyber) | Asymmetric algorithm for key establishment | FIPS PUB 203 | ML-KEM-1024 for all classification levels. |
| ML-DSA (previously CRYSTALS-Dilithium) | Asymmetric algorithm for digital signatures in any use case, including signing firmware and software | FIPS PUB 204 | ML-DSA-87 for all classification levels. |
| Secure Hash Algorithm (SHA) | Algorithm for computing a condensed representation of information | FIPS PUB 180-4 | Use SHA-384 or SHA-512 for all classification levels. |
| Leighton-Micali Signature (LMS) & Xtended Merkle Signature Scheme (XMSS) | Asymmetric algorithm for digitally signing firmware and software | NIST SP 800-208 | All parameters approved for all classification levels. LMS SHA-256/192 is recommended. |

The last row is under the heading "Algorithms Allowed in Specific Applications".

## What is not in CNSA 2.0

> While SLH-DSA is hash-based, it is not part of CNSA

Page 11.

Note for asclepius: the tool reports ML-KEM-768, ML-DSA-65, SLH-DSA and hybrid key exchange as
quantum-safe. Those are not CNSA 2.0 parameter sets. For this reason no screen of the tool calls its
post-quantum share a "CNSA 2.0" share.

The signer of asclepius also uses ML-DSA-65. A signed statement of asclepius is not a CNSA 2.0
signature. See [cmvp-5581-go-cryptographic-module.md](cmvp-5581-go-cryptographic-module.md).

## The dates

Page 17, under the question "What is NSA's recommended timeframe for CNSA 2.0 adoption?"

> NSA intends that all NSS will be quantum-resistant well ahead of the 2035 goal outlined in NSM-10.

> CNSSP 15 states that by January 1, 2027, CNSA 2.0 algorithms will be required in all new acquisitions for NSS and NIAP Protection Profiles are being updated to enable QR certification before this date.

> By December 31, 2030, all NSS equipment and services that cannot support CNSA 2.0 must be phased out unless otherwise granted an exception.

> By December 31, 2031, CNSA 2.0 algorithms are mandated for use, unless otherwise noted, to achieve full QR for NSS.

Note for asclepius: the September 2022 advisory had a timeline for each kind of equipment (software
and firmware signing, web browsers and servers, networking equipment, operating systems). Ver. 2.2
has no such table. The four dates above apply to all NSS, and they are the only CNSA dates that
asclepius states.

## The profile `--profile cnsa-2.0`

`profiles.py` reads each finding against the table above. ML-KEM-1024 and ML-DSA-87 are
"approved". LMS and XMSS are "approved for software and firmware signing only": the table puts them
under "Algorithms Allowed in Specific Applications". SLH-DSA is "not approved" (page 11). A
classical or weakened algorithm is not in the table. The table does not name a hybrid group, so a
hybrid with ML-KEM-1024 is "not settled by the scan". The profile states the four dates of page 17,
and no other CNSA date.

## Ids in the code

The table writes "AES" with "256-bit keys". The id `AES-256` in `frameworks.py` is composed from the
two. The other ids are the words of the table.
