# Test vectors

## `acvp-ml-dsa-65-sigver.json`

The NIST ACVP signature verification vectors for ML-DSA-65 (FIPS 204), external interface, no
pre-hash. The test `TestACVPSigVer65` verifies each vector. The file is in the repository, so the
tests need no network.

| Item | Value |
|---|---|
| Source repository | <https://github.com/usnistgov/ACVP-Server> |
| Commit | `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01) |
| Source file | `gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json` |
| SHA-256 of the source file | `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a` |
| Date read | 2026-12-08 |
| SHA-256 of `acvp-ml-dsa-65-sigver.json` | `5c057500e9249b3e5a7a61236eb20e78b1a00d60ac748c1762a94463dc03a6cc` |

### Changes from the source file

This file is a part of the source file, made on 2026-12-08:

- It has one test group of the twelve: `tgId` 3 (`ML-DSA-65`, `external`, `pure`), with its 15 tests.
- Each test keeps the fields `tcId`, `testPassed`, `pk`, `message`, `context`, `signature` and
  `reason`. The fields `sk`, `deferred` and `hashAlg` are removed. No secret key is in this file.
- The values are not changed.

### Licence

The source is NIST-developed software. Its notice follows, as the source repository gives it.

> NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create derivative works of the software or any portion of the software, and you may copy and distribute such modifications or works. Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software.
>
> NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.
>
> You are solely responsible for determining the appropriateness of using and distributing the software and you assume all risks associated with its use, including but not limited to the risks and costs of program errors, compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or interruption of operation. This software is not intended to be used in any situation where a failure could cause risk of injury or damage to property. The software developed by NIST employees is not subject to copyright protection within the United States.
