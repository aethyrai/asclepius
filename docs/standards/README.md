# Primary documents

asclepius uses dates, section names and the facts of its signing module from primary documents.
This folder records what each document says, as verbatim quotes with page numbers. No value in the code comes
from a summary or from a vendor article.

| Document | File | Used by |
|---|---|---|
| OMB Memorandum M-26-15 | [omb-m-26-15.md](omb-m-26-15.md) | The exposure score (threat horizon), the `omb-m-26-15` plan format |
| NIST IR 8547 | [nist-ir-8547.md](nist-ir-8547.md) | The exposure score, the migration targets |
| NSA CNSA 2.0 FAQ | [cnsa-2.0-faq.md](cnsa-2.0-faq.md) | The control list of `--framework cnsa-2.0`, the table of `--profile cnsa-2.0` (`profiles.py`) |
| CMMC Assessment Guide, Level 2 | [cmmc-assessment-guide-l2.md](cmmc-assessment-guide-l2.md) | The control list of `--framework cmmc` |
| FIPS 140-3 certificate #5581 and its security policy | [cmvp-5581-go-cryptographic-module.md](cmvp-5581-go-cryptographic-module.md) | The signer program (`signer/`) and its build script |

## Values that the code takes from these documents

| Value | Source | Quote location |
|---|---|---|
| 2030: horizon for key establishment | M-26-15, Phase 3. IR 8547 gives the date December 31, 2030. | M-26-15 main body page 4. IR 8547 page 13. |
| 2031: horizon for digital signatures | M-26-15, Phase 4. IR 8547 gives the date December 31, 2031. | M-26-15 main body page 5. IR 8547 page 13. |
| 2030: deprecation of quantum-vulnerable public-key algorithms | IR 8547 | Pages 13, 15, 16 and 17 |
| 2035: disallowance of the same algorithms | IR 8547 | Pages 13, 15, 16 and 17 |
| 2035: full migration | M-26-15, Phase 5 | Main body page 5 |
| January 2, 2030: TLS 1.3 support | M-26-15, Appendix A | Appendix A page 3 |
| The nine required plan sections | M-26-15, Appendix B | Appendix B page 1 |
| January 1, 2027; December 31, 2030; December 31, 2031; 2035: the dates of `--profile cnsa-2.0` | CNSA 2.0 FAQ Ver. 2.2 | Page 17 |

## How to check a record

1. Download the PDF from the URL in the record.
2. Run `sha256sum <file>`.
3. Compare the result with the SHA-256 in the record.

If the hash differs, the publisher changed the file. Read the new file and update the record before
you change a value in the code.

## Rules for this folder

- A quote is exact text from the PDF. Each quote is in a block quote.
- A quote leaves out the footnote reference numbers that the PDF prints inside a sentence, and it
  joins the lines of the PDF. No other text is changed.
- A sentence outside a block quote is a note from the maintainers of asclepius. It is not the text
  of the document.
- These records are not legal advice, and they do not replace the documents.
