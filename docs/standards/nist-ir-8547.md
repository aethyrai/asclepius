# NIST IR 8547

| Field | Value |
|---|---|
| Title | Transition to Post-Quantum Cryptography Standards |
| Number | NIST Internal Report (IR) 8547 |
| Date | October 2026 (final) |
| Authors | Dustin Moody, Ray Perlner, Andrew Regenscheid, Angela Robinson, David Cooper |
| DOI | https://doi.org/10.6028/NIST.IR.8547 |
| URL | https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf |
| Landing page | https://csrc.nist.gov/pubs/ir/8547/final |
| Retrieved | 2026-12-07 |
| SHA-256 of the PDF | `3049cdfdd7c20417cf588a3d55ace6e8813982d1499502b7ef69e9593b2dc280` |
| Length | 34 PDF pages |

Page numbers below are the numbers printed on the pages. Printed page 13 is PDF page 20.

This record uses the final report of October 2026. An initial public draft of November 2024 exists
at a different URL. Do not use the draft.

## The transition schedule

> NIST will deprecate quantum-vulnerable public-key cryptography after 2030 and disallow its use
> under NIST standards and guidelines after 2035. The 2030-2035 deprecation window accommodates
> lower-risk systems and applications with legacy constraints while full migration concludes.
> Crucially, this window does not alter the earlier deadlines that apply to high value assets, high
> impact systems, and other high-sensitivity federal systems under EO 14412 and OMB M-26-15.

Page 13.

## The earlier dates for the most sensitive systems

> These systems must adopt post-quantum cryptography for key establishment by December 31, 2030, and
> for digital signatures by December 31, 2031.

Page 13. "These systems" are high value assets and high impact systems, as the sentence before the
quote in the report states.

> National Security Memorandum 10 [NSM10] established 2035 as the target for completing the federal
> migration to post-quantum cryptography. That overall goal remains in place.

Page 13.

## What the status terms mean

> • Deprecated means that the algorithm and key length/strength may be used, but there is some
> security risk. The data owner must examine this risk potential and decide whether to continue to
> use a deprecated algorithm or key length.
> • Disallowed means that the algorithm, key length/strength, parameter set, or scheme is no longer
> allowed for the stated purpose.
> • Legacy use means that the algorithm, scheme, or parameter set may only be used to process already
> protected information (e.g., to decrypt ciphertext data or to verify a digital signature).

Page 14.

## Digital signatures: Table 2

Table 2, "Quantum-vulnerable digital signature algorithms", page 15:

| Digital Signature Algorithm Family | Parameters | Transition |
|---|---|---|
| ECDSA [FIPS186] | ≥ 112 bits of classical security strength | Deprecated after 2030. Disallowed after 2035. |
| EdDSA [FIPS186] | ≥ 128 bits of classical security strength | Deprecated after 2030. Disallowed after 2035. |
| RSA [FIPS186] | ≥ 112 bits of classical security strength | Deprecated after 2030. Disallowed after 2035. |

> NIST will instead deprecate all quantum-vulnerable digital signature algorithms after 2030 and
> disallow their use under NIST standards and guidelines after 2035.

Page 15.

## Key establishment: Table 4

Table 4, "Quantum-vulnerable key-establishment schemes", pages 16 and 17:

| Key-Establishment Scheme | Parameters | Transition |
|---|---|---|
| Finite Field DH and MQV [SP80056A] | ≥ 112 bits of classical security strength | Deprecated after 2030. Disallowed after 2035. |
| Elliptic Curve DH and MQV [SP80056A] | ≥ 112 bits of classical security strength | Deprecated after 2030. Disallowed after 2035. |
| RSA [SP80056B] | ≥ 112 bits of classical security strength | Deprecated after 2030. Disallowed after 2035. |

> Similar to the transition for digital signature algorithms, NIST will deprecate all quantum-
> vulnerable cryptography after 2030 and disallow its use under NIST standards and guidelines after
> 2035.

Page 17.

## Symmetric cryptography

> NIST has a few symmetric cryptography standards at the 112-bit security level, which will be
> disallowed in 2030.

Page 18.

## Comparison with the earlier statements of the project

| Earlier statement of the project | The report | Result |
|---|---|---|
| Deprecation in 2030 | "Deprecated after 2030" in Tables 2 and 4 | Agrees |
| Disallowance in 2035 | "Disallowed after 2035" in Tables 2 and 4 | Agrees |
| 2030 for key establishment and 2031 for signatures (M-26-15) | "by December 31, 2030, and for digital signatures by December 31, 2031" | Agrees |

Note: "after 2030" and "after 2035" are the words of the report. The last permitted year is the year
that the report names.
