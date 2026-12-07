"""Compliance control lists and plan formats.

A cryptographic inventory is EVIDENCE for a control. It is not an assessment of the control, and
it does not show that an organization satisfies it. Each row below names the document section that
justifies the mapping (`source`), and the revision that was read.

The maintainer approved each row (2026-12-07). Rule of the design: a control without a primary
source does not go in.

How each list was checked:
- NIST SP 800-53: ids and titles from the NIST OSCAL catalog, release 5.2.0.
- NIST SP 800-171: revision 2 from the NIST PDF; revision 3 from the NIST OSCAL catalog 1.1.0.
  The two revisions are in one list, and every output shows the revision beside the id.
- OMB M-26-15: from the memorandum, recorded in docs/standards/omb-m-26-15.md. The memorandum
  prints its heading numbers separately ("3.", "C.", "2."); an id such as "3.C.2" is composed.
- CMMC: ids and titles from the CMMC Assessment Guide Level 2, Version 2.13 (the maintainer supplied
  the PDF), recorded in docs/standards/cmmc-assessment-guide-l2.md.
- CNSA 2.0: the algorithm table of the NSA FAQ Ver. 2.2, October 2026 (the maintainer supplied the
  PDF), recorded in docs/standards/cnsa-2.0-faq.md. CNSA 2.0 has no control ids: a row is an
  algorithm of the table. The id "AES-256" is composed from "AES" and "256-bit keys".

`PENDING_VERIFICATION` holds rows that no one has read from the primary document. It is empty now.
A framework in it is not offered, and `--framework <name>` is an error for it.

NOT in the list, and why:
- "Data at rest" controls (SC-28, SC-28(1), 800-171 3.13.16): the scan sees algorithm names. It does
  not see whether stored data is encrypted.
- IA-7: about how a module authenticates its operators. An algorithm inventory is no evidence.

`CONTROL_ID_PATTERNS` holds one regex for each framework, and a test fails on an id that does not
match — a made-up id cannot ship.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Control:
    framework: str     # display name
    revision: str      # "r5", "r2", "2.0", ...
    control: str       # id as the primary document writes it
    title: str
    source: str        # document and section that justify the mapping, and a known limit

    def as_dict(self) -> dict[str, str]:
        # `statement` is the key that 0.1.0 attestations used for the title: kept for readers of both
        return {"framework": self.framework, "control": self.control, "statement": self.title,
                "revision": self.revision, "title": self.title, "source": self.source}


_53 = "NIST SP 800-53"
_171 = "NIST SP 800-171"
_OMB = "OMB M-26-15"
_OMB_REV = "2026-06-24"
# The scan sees algorithm NAMES. It cannot see whether a module holds a CMVP validation certificate.
_NO_VALIDATION = " Limit: algorithm use only; module validation (FIPS 140, CMVP) is not examined."
_CRYPTO_ONLY = " Limit: the inventory covers cryptographic assets only, not all system components."
_CNSA_SRC = ("NSA, CNSA 2.0 FAQ Ver. 2.2 (October 2026), table \"Commercial National Security Algorithm "
             "Suite 2.0\", page {} — docs/standards/cnsa-2.0-faq.md")


def _c53(control: str, title: str, limit: str = "") -> Control:
    return Control(_53, "r5", control, title,
                   f"NIST SP 800-53 r5 (catalog release 5.2.0), control {control}." + limit)


def _c171(revision: str, control: str, title: str, limit: str = "") -> Control:
    return Control(_171, revision, control, title, f"NIST SP 800-171 {revision}, requirement {control}." + limit)


def _omb(control: str, title: str, where: str) -> Control:
    return Control(_OMB, _OMB_REV, control, title,
                   f"OMB Memorandum M-26-15 (June 24, 2026), {where} — docs/standards/omb-m-26-15.md")


def _cmmc(control: str, title: str, page: int, limit: str = "") -> Control:
    return Control("CMMC", "Level 2, guide v2.13", control, title,
                   f"CMMC Assessment Guide Level 2, Version 2.13 (September 2024), page {page} — "
                   "docs/standards/cmmc-assessment-guide-l2.md." + limit)


def _cnsa(control: str, title: str, page: int) -> Control:
    return Control("CNSA 2.0", "FAQ v2.2", control, title, _CNSA_SRC.format(page))


CONTROLS: dict[str, tuple[Control, ...]] = {
    "nist-800-53": (
        _c53("SC-8", "Transmission Confidentiality and Integrity"),
        _c53("SC-8(1)", "Cryptographic Protection"),
        _c53("SC-12", "Cryptographic Key Establishment and Management"),
        _c53("SC-12(3)", "Asymmetric Keys"),
        _c53("SC-13", "Cryptographic Protection"),
        _c53("SC-17", "Public Key Infrastructure Certificates"),
        _c53("IA-5(2)", "Public Key-based Authentication"),
        _c53("CM-8", "System Component Inventory", _CRYPTO_ONLY),
    ),
    "nist-800-171": (
        _c171("r2", "3.5.10", "Store and transmit only cryptographically-protected passwords."),
        _c171("r2", "3.13.8", "Implement cryptographic mechanisms to prevent unauthorized disclosure of CUI "
                              "during transmission unless otherwise protected by alternative physical safeguards."),
        _c171("r2", "3.13.10", "Establish and manage cryptographic keys for cryptography employed in "
                               "organizational systems."),
        _c171("r2", "3.13.11", "Employ FIPS-validated cryptography when used to protect the confidentiality of CUI.",
              _NO_VALIDATION),
        _c171("r3", "03.13.08", "Transmission and Storage Confidentiality"),
        _c171("r3", "03.13.10", "Cryptographic Key Establishment and Management"),
        # r3 does not say "FIPS-validated": the organization defines the types of cryptography
        _c171("r3", "03.13.11", "Cryptographic Protection",
              " Limit: algorithm use only; the scan does not examine whether the organization-defined "
              "types of cryptography are met."),
    ),
    "omb-m-26-15": (
        _omb("3.A", "Action One: prioritized migration of cryptographic systems", "section 3.A, main body page 2"),
        _omb("3.B", "Action Two: PQC Migration Plan", "section 3.B, main body page 2"),
        _omb("3.C.2", "Risk-Based Prioritization", "section 3.C.2, main body page 3"),
        _omb("3.C.5", "Making Use of Automation", "section 3.C.5, main body page 4"),
        _omb("Appendix A.2", "Quantum-Vulnerable Algorithms", "Appendix A, section 2, page 2"),
        _omb("Appendix A.4", "The Role of TLS 1.3 in PQC Migration", "Appendix A, section 4, page 3"),
        _omb("Appendix A.6", "Leveraging Automation for Discovery and Enforcement", "Appendix A, section 6, page 4"),
        _omb("Appendix B.2", "Agency Migration Plan Requirements", "Appendix B, section 2, page 1"),
    ),
    "cmmc": (
        _cmmc("IA.L2-3.5.10", "Cryptographically-Protected Passwords", 132),
        _cmmc("SC.L2-3.13.8", "Data in Transit", 227),
        _cmmc("SC.L2-3.13.10", "Key Management", 231),
        _cmmc("SC.L2-3.13.11", "CUI Encryption", 234, _NO_VALIDATION),
    ),
    "cnsa-2.0": (
        _cnsa("AES-256", "Symmetric block cipher for information protection (FIPS PUB 197)", 7),
        _cnsa("ML-KEM-1024", "Asymmetric algorithm for key establishment (FIPS PUB 203)", 7),
        _cnsa("ML-DSA-87", "Asymmetric algorithm for digital signatures (FIPS PUB 204)", 7),
        _cnsa("SHA-384", "Secure Hash Algorithm (FIPS PUB 180-4)", 8),
        _cnsa("SHA-512", "Secure Hash Algorithm (FIPS PUB 180-4)", 8),
        _cnsa("LMS", "Digitally signing firmware and software (NIST SP 800-208)", 8),
        _cnsa("XMSS", "Digitally signing firmware and software (NIST SP 800-208)", 8),
    ),
}

# Proposed rows that NO ONE has read from the primary document yet. Not offered to a user, and not
# put into an attestation. Empty now: see the module docstring.
PENDING_VERIFICATION: dict[str, tuple[Control, ...]] = {}

# One regex for each framework: the id form of its primary document.
CONTROL_ID_PATTERNS: dict[str, str] = {
    "nist-800-53": r"[A-Z]{2}-\d{1,2}(\(\d{1,2}\))?",
    "nist-800-171": r"(3\.\d{1,2}\.\d{1,2}|03\.\d{2}\.\d{2})",          # r2 form | r3 form
    "omb-m-26-15": r"(3\.[A-D](\.\d)?|Appendix [AB]\.\d)",
    "cmmc": r"[A-Z]{2}\.L[123]-3\.\d{1,2}\.\d{1,2}",
    "cnsa-2.0": r"(AES-256|ML-KEM-1024|ML-DSA-87|SHA-384|SHA-512|LMS|XMSS)",
}

# Verbatim, in the order of docs/standards/omb-m-26-15.md (Appendix B, section 2). A test compares.
OMB_M_26_15_SECTIONS: tuple[str, ...] = (
    "A system prioritization strategy with risk-based justification",
    "Timelines and milestones to achieve all three migration phases",
    "Timelines and milestones for testing and deployment to meet the TLS 1.3 support deadline "
    "established by this memorandum",
    "The methodologies and automated tools used for the cryptographic inventory",
    "A plan for implementing a cryptographic agile architecture",
    "A third-party coordination plan",
    "An estimate of funding and personnel resources required",
    "A risk management strategy for the migration period",
    "A section defining governance roles and responsibilities",
)

UNFILLED = "NOT FILLED BY THE SCAN. The owner must complete this section."

# Goes into the signed attestation beside the control list: a reader must not take a list of
# controls for a statement that the system satisfies them.
CONTROLS_NOTE = ("A cryptographic inventory is EVIDENCE for these controls. It is not an assessment of a "
                 "control, and it does not show that the system satisfies one.")
_CNSA_NOTE = (" For CNSA 2.0: quantum_ready does not test the CNSA 2.0 parameter sets. The scan reports "
              "ML-KEM-768, ML-DSA-65, SLH-DSA and hybrid key exchange as quantum-safe, and CNSA 2.0 approves "
              "only the algorithms in this list.")


def controls_note(framework: str | None) -> str:
    return CONTROLS_NOTE + (_CNSA_NOTE if _key(framework) == "cnsa-2.0" else "")


def _key(framework: str | None) -> str:
    return (framework or "").strip().lower()


def controls_for(framework: str | None) -> tuple[Control, ...] | None:
    return CONTROLS.get(_key(framework))


def is_pending(framework: str | None) -> bool:
    """True for a framework whose rows wait for a check against the primary document."""
    return _key(framework) in PENDING_VERIFICATION


def migration_sections(framework: str | None) -> tuple[str, ...] | None:
    """The required plan sections of a framework that defines a plan format, else None."""
    return OMB_M_26_15_SECTIONS if _key(framework) == "omb-m-26-15" else None
