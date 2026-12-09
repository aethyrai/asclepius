# Roadmap

Version 0.2.1 is a beta. This page lists what is not built. Each item is a good first issue to open.

## Not built

| Item | Why it matters | Notes |
|---|---|---|
| A signer for Windows | The signing commands refuse on Windows. A scan works there. | The certificate lists module builds for Windows. The project must build and test the signer program there. |
| A signer for Intel Macs | The signing commands refuse on a Mac with an Intel processor. | The certificate lists no module build for that platform. It needs a later certificate. |
| A syntax-tree scan for more languages | Only Python has one. For other languages a pattern can match a comment. | tree-sitter grammars for JavaScript, Go, Java and Rust. |
| A scan of compiled programs and archives | The scan does not look inside a `.jar`, a `.whl` or a binary. It reports their count. | Symbol and string search in ELF, PE and Mach-O files. |
| Network observations | A file scan does not know what a server negotiates. | Read a capture or a scanner export, and reconcile it with the CBOM. No live probe by default. |
| A hint for module validation (FIPS 140) | The rule "use validated cryptography" needs a certificate. The tool sees algorithm names only. | Compare the dependency list with a copy of the NIST CMVP list. A hint, not proof. |
| Automatic code changes | The tool writes a plan and example code. It does not edit source. | A separate, opt-in tool. |
| A CNSA 2.0 signature | The signer uses ML-DSA-65. CNSA 2.0 approves ML-DSA-87 only. | The record of certificate #5581 lists ML-DSA-65 as the parameter set. An ML-DSA-87 signer inside a certificate needs a module certificate that lists ML-DSA-87. |
| CNSA 2.0 share | The dashboard shows a post-quantum share. CNSA 2.0 approves fewer parameter sets. | Count only ML-KEM-1024 and ML-DSA-87 for a CNSA figure. |
| Speed of the embedded-key pass | The search for a key inside a text file runs in Python. | Move the first filter into the Rust module. |

## Known limits of detection

- A PEM block with no END line gives no finding. A cut or redacted key in a document is the usual
  cause.
- A file with a name that ends in `.pack.sh` is not scanned. This is a rest of an older file format.
- A WireGuard file with a `PresharedKey` is reported as classical key exchange with no qualifier.
- A source-pattern match on a line that the settings reader owns is not shown.
- A policy file that ignores a finding by the text of a removed 0.1.0 rule no longer matches. See
  the changelog.
- `asc attest` does not apply the ignore rules of a policy file. `asc pq-scan` applies them. Signed
  evidence states each finding.
- `asc attest` writes three files. If the disk fails between two of the renames, an older set of
  evidence files in the same place can be lost. No mixed set stays.

## How to propose an item

Open an issue. Say what the tool does today, what you need, and one real example.
