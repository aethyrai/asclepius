"""Mitigation knowledge layer — turn a quantum-vulnerable finding into concrete remediation.

Given a finding's algorithm/detail and the file it was found in, this produces *reviewable*
guidance: the disambiguated PQ target (key-exchange -> ML-KEM vs signature -> ML-DSA, instead of
the lumped "ML-KEM / ML-DSA"), a transitional hybrid, the right PQC library for the detected
language, a before->after snippet, and the ordered migration steps.

Fully offline and deterministic — a static knowledge base, NO network and NO LLM. asclepius never
rewrites your crypto; it tells you exactly what to change so a human reviews and applies it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# --- value types -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Usage:
    """One way a primitive is used, and where that usage migrates to."""

    kind: str          # "signature" | "key-exchange" | "encryption" | "hash" | "symmetric"
    classical: str     # the classical primitive(s), e.g. "Ed25519 / ECDSA"
    pq_target: str     # FIPS target, e.g. "ML-DSA-65"
    strong_target: str   # the higher-strength parameter set, e.g. "ML-DSA-87" (shown as "higher strength")
    hybrid: str = ""   # transitional hybrid (key-exchange only), e.g. "X25519MLKEM768"


@dataclass(frozen=True)
class Lib:
    """The recommended PQC library for one language."""

    name: str          # human name
    install: str       # one-line install/wire-up hint
    manifest: str      # the dependency manifest to add it to


@dataclass(frozen=True)
class Mitigation:
    """The remediation for one cryptographic family."""

    family: str
    summary: str
    usages: tuple[Usage, ...]
    cwe: tuple[str, ...] = ()
    steps: tuple[str, ...] = ()
    extra: str = field(default="")   # optional caveat (e.g. "Grover-weakened, not Shor-breakable")
    transition: str = field(default="")   # the NIST IR 8547 dates, for a Shor-breakable family


# --- language detection ----------------------------------------------------------------------

_LANG_BY_EXT = {
    ".py": "python", ".pyi": "python",
    ".js": "node", ".jsx": "node", ".mjs": "node", ".cjs": "node",
    ".ts": "node", ".tsx": "node",
    ".go": "go",
    ".rs": "rust",
    ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java",
    ".cs": "dotnet",
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".hh": "c",
    ".rb": "ruby",
    ".php": "php",
    ".swift": "swift",
    ".ex": "erlang", ".exs": "erlang", ".erl": "erlang",
}


def language_of(location: str) -> str:
    """Infer the programming language from a finding's `file[:line]`; "" if not a known source ext."""
    path = location.split(":", 1)[0].lower()
    base = path.rsplit("/", 1)[-1]
    dot = base.rfind(".")
    return _LANG_BY_EXT.get(base[dot:], "") if dot > 0 else ""


# Recommended, offline-installable PQC library per language. All are public packages.
LIBS: dict[str, Lib] = {
    "python": Lib("oqs-python (liboqs)", "pip install oqs", "requirements.txt / pyproject.toml"),
    "node": Lib("@noble/post-quantum", "npm i @noble/post-quantum", "package.json"),
    "go": Lib("crypto/mlkem (stdlib, Go 1.24+) + cloudflare/circl for ML-DSA",
              "go get github.com/cloudflare/circl", "go.mod"),
    "rust": Lib("the ml-kem and ml-dsa crates (RustCrypto)", "cargo add ml-kem ml-dsa", "Cargo.toml"),
    "java": Lib("Bouncy Castle PQC (org.bouncycastle.pqc)", "add bcprov-jdk18on >= 1.78",
                "pom.xml / build.gradle"),
    "dotnet": Lib("Bouncy Castle (BouncyCastle.Cryptography, PQC)",
                  "dotnet add package BouncyCastle.Cryptography", "*.csproj"),
    "c": Lib("liboqs (Open Quantum Safe)", "link liboqs; #include <oqs/oqs.h>",
             "CMakeLists.txt / Makefile"),
    "ruby": Lib("liboqs binding (oqs.rb / FFI)", "gem install oqs", "Gemfile"),
    "php": Lib("OpenSSL 3.5+ with oqs-provider", "enable oqs-provider in openssl.cnf", "composer.json"),
    "swift": Lib("swift-crypto (ML-KEM / ML-DSA) or liboqs", "add swift-crypto >= 3.x", "Package.swift"),
    "erlang": Lib("liboqs via NIF (or OpenSSL 3.5 oqs-provider)", "wrap liboqs", "rebar.config / mix.exs"),
}
GENERIC_LIB = Lib("liboqs (Open Quantum Safe)", "use a liboqs binding for your language",
                  "your dependency manifest")


def library_for(language: str) -> Lib:
    return LIBS.get(language, GENERIC_LIB)


# --- usage constructors ----------------------------------------------------------------------


def _sig(classical: str) -> Usage:
    return Usage("signature", classical, "ML-DSA-65", "ML-DSA-87")


def _kex(classical: str) -> Usage:
    return Usage("key-exchange", classical, "ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768")


_VULN_CWE = ("CWE-327",)
_WEAK_CWE = ("CWE-326", "CWE-328")

_STEPS_ASYM = (
    "Add the PQC library to your dependency manifest.",
    "Introduce a hybrid wrapper (classical + PQ) so interop doesn't break mid-migration.",
    "Run both in parallel during cutover (dual-sign, or concatenate the hybrid shared secret).",
    "Flip verifiers/peers to require the PQ algorithm once both sides support it.",
    "Remove the classical primitive, then re-run `asclepius pq-scan` and re-attest.",
)
_STEPS_REPLACE = (
    "Replace the weak primitive with the stronger one below.",
    "Rotate any keys/digests produced by the old primitive.",
    "Re-run `asclepius pq-scan` to confirm it's cleared.",
)


# --- the knowledge base ----------------------------------------------------------------------
# Ordered: most specific token first. Each entry is (compiled token test, Mitigation).

# NIST IR 8547 (October 2026), Tables 2 and 4: quantum-vulnerable public-key algorithms are
# "Deprecated after 2030" and "Disallowed after 2035". Recorded in docs/standards/nist-ir-8547.md.
DEPRECATED_AFTER = 2030
DISALLOWED_AFTER = 2035
TRANSITION = (f"NIST IR 8547: deprecated after {DEPRECATED_AFTER}, disallowed after {DISALLOWED_AFTER}. "
              "OMB M-26-15 sets earlier dates for high value assets and high impact systems: 2030 for key "
              "establishment, 2031 for digital signatures.")


def _m(family: str, summary: str, usages: tuple[Usage, ...], *, weak: bool = False,
       steps: tuple[str, ...] = _STEPS_ASYM, extra: str = "") -> Mitigation:
    return Mitigation(family, summary, usages, _WEAK_CWE if weak else _VULN_CWE, steps, extra,
                      "" if weak else TRANSITION)


_RSA = _m("RSA", "RSA is Shor-breakable; both its signing and key-transport uses must migrate.",
          (_sig("RSA (RSASSA-PKCS1 / PSS)"), Usage("encryption", "RSA-OAEP / key transport",
           "ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768")))
_CURVE25519 = _m("Curve25519", "Ed25519/X25519 are classical ECC (Shor-breakable) despite their "
                 "modern reputation — split by usage.",
                 (_sig("Ed25519 / Ed448"), _kex("X25519 / X448")))
_ED25519 = _m("Ed25519", "Ed25519/EdDSA are classical signatures (Shor-breakable).",
              (_sig("Ed25519 / Ed448 / EdDSA"),))
_X25519 = _m("X25519", "X25519/X448 are classical key agreement (Shor-breakable).",
             (_kex("X25519 / X448"),))
_ECDSA = _m("ECDSA", "ECDSA is a classical signature (Shor-breakable).", (_sig("ECDSA"),))
_ECDH = _m("ECDH", "ECDH is classical key agreement (Shor-breakable).", (_kex("ECDH"),))
_ECC = _m("ECC", "Elliptic-curve crypto is Shor-breakable — split by usage (sign vs key agreement).",
          (_sig("ECDSA"), _kex("ECDH")))
_DH = _m("Diffie-Hellman", "Finite-field DH key exchange is Shor-breakable.", (_kex("DH / DHE"),))
_DSA = _m("DSA", "DSA signatures are Shor-breakable.", (_sig("DSA"),))
_JWT = _m("JWT", "JWTs signed with RS*/ES*/PS*/EdDSA use classical (Shor-breakable) signatures.",
          (_sig("RS* / ES* / PS* / EdDSA JWS"),))
_SSH = _m("SSH", "SSH host/user keys and classical kex are Shor-breakable.",
          (_sig("ssh-rsa / ecdsa / ed25519 keys"),
           Usage("key-exchange", "ecdh / curve25519 kex", "ML-KEM-768", "ML-KEM-1024",
                 "sntrup761x25519 / X25519MLKEM768")))
_TLS = _m("TLS", "Classical TLS key exchange is Shor-breakable.",
          (Usage("key-exchange", "ECDHE / DHE / X25519", "ML-KEM-768", "ML-KEM-1024",
                 "X25519MLKEM768"),))
_HASH = _m("Legacy hash", "MD5/SHA-1 are broken classically; Grover compounds it.",
           (Usage("hash", "MD5 / SHA-1", "SHA-256/384/512", "SHA-384 or SHA-3"),),
           weak=True, steps=_STEPS_REPLACE, extra="Weakened/broken, not Shor-breakable — upgrade the hash.")
_SYM = _m("Weak symmetric", "DES/3DES/RC4 are broken; AES-128 is Grover-weakened.",
          (Usage("symmetric", "DES / 3DES / RC4 / AES-128", "AES-256-GCM", "AES-256-GCM"),),
          weak=True, steps=_STEPS_REPLACE,
          extra="Grover halves key strength — AES-256 keeps a 128-bit post-quantum margin.")

# (regex over the UPPERCASED algorithm text, mitigation-or-None). First match wins, so the
# more specific / both-usages families are tested before the single-usage ones (e.g. the generic
# "Elliptic-curve crypto (ECDSA/ECDH/EC…)" rule name must classify as ECC-both, not ECDSA-only).
# already-PQ algorithms (ML-KEM/ML-DSA/SLH-DSA/FN-DSA + hybrids) → no mitigation needed
_PQ_SAFE = re.compile(r"ML-?KEM|ML-?DSA|SLH-?DSA|FN-?DSA|KYBER|DILITHIUM|SPHINCS|FALCON|X25519MLKEM|SNTRUP")
_RULES: tuple[tuple[re.Pattern, Mitigation | None], ...] = (
    (_PQ_SAFE, None),
    (re.compile(r"\bJWT\b|\bJWS\b"), _JWT),
    (re.compile(r"\bSSH\b"), _SSH),
    (re.compile(r"\bTLS\b"), _TLS),
    (re.compile(r"\bRSA\b"), _RSA),
    (re.compile(r"CURVE25519 FAMILY|(?=.*ED25519)(?=.*X25519)"), _CURVE25519),
    (re.compile(r"ELLIPTIC|EC PRIVATE|\bEC\b|(?=.*ECDSA)(?=.*ECDH)"), _ECC),
    (re.compile(r"ED25519|ED448|EDDSA"), _ED25519),
    (re.compile(r"X25519|X448|CURVE25519"), _X25519),
    (re.compile(r"ECDSA"), _ECDSA),
    (re.compile(r"ECDH"), _ECDH),
    (re.compile(r"DIFFIE-?HELLMAN|\bDHE?\b"), _DH),
    (re.compile(r"\bDSA\b"), _DSA),
    (re.compile(r"\bMD5\b|SHA-?1\b|LEGACY HASH"), _HASH),
    # \bSYMMETRIC: the word "asymmetric" must not classify as a weak symmetric cipher
    (re.compile(r"\b3?DES\b|TRIPLEDES|DESEDE|\bRC[24]\b|ARC4|ARCFOUR|AES-?128|\bSYMMETRIC"), _SYM),
)


# Each family by its name: a plan file names a family, and the advice comes from this table.
FAMILIES: dict[str, Mitigation] = {m.family: m for _rx, m in _RULES if m is not None}


def mitigation_for(algo_or_detail: str) -> Mitigation | None:
    """Classify a finding's algorithm/detail text into a Mitigation; None if already PQ / unknown.

    Works on either the short algorithm name or the full finding detail: the trailing advice (which
    cites the ML-KEM/ML-DSA *target*) is dropped first, so it can't be mistaken for already-PQ crypto.
    """
    text = (algo_or_detail or "").split(" — ")[0].upper()
    for rx, mit in _RULES:
        if rx.search(text):
            return mit
    return None


# --- before -> after snippets, keyed by (language, usage.kind) --------------------------------
# Illustrative scaffolding, NOT drop-in: they show the migration pattern + the right API surface.

_SNIPPETS: dict[tuple[str, str], tuple[str, str]] = {
    ("python", "signature"): (
        "from cryptography.hazmat.primitives.asymmetric import ed25519\n"
        "sk = ed25519.Ed25519PrivateKey.generate()\n"
        "sig = sk.sign(msg)",
        "import oqs  # liboqs — ML-DSA-65 (FIPS 204)\n"
        "with oqs.Signature(\"ML-DSA-65\") as signer:\n"
        "    pub = signer.generate_keypair()\n"
        "    sig = signer.sign(msg)\n"
        "# transitional: dual-sign (Ed25519 + ML-DSA-65) until verifiers accept PQ"),
    ("python", "key-exchange"): (
        "from cryptography.hazmat.primitives.asymmetric import x25519\n"
        "sk = x25519.X25519PrivateKey.generate()\n"
        "shared = sk.exchange(peer_pub)",
        "import oqs  # liboqs — ML-KEM-768 (FIPS 203)\n"
        "with oqs.KeyEncapsulation(\"ML-KEM-768\") as kem:\n"
        "    pub = kem.generate_keypair()\n"
        "    ct, shared = kem.encap_secret(peer_pub)\n"
        "# transitional hybrid: X25519MLKEM768 (concat the X25519 + ML-KEM secrets)"),
    ("rust", "signature"): (
        "use ed25519_dalek::{SigningKey, Signer};\n"
        "let sk = SigningKey::generate(&mut OsRng);\n"
        "let sig = sk.sign(msg);",
        "use ml_dsa::{KeyGen, MlDsa65, signature::Signer};  // the `ml-dsa` crate (FIPS 204)\n"
        "let kp = MlDsa65::key_gen(&mut rng);\n"
        "let sig = kp.signing_key().sign(msg);\n"
        "// transitional: dual-sign (Ed25519 + ML-DSA-65) during cutover"),
    ("rust", "key-exchange"): (
        "use x25519_dalek::{EphemeralSecret, PublicKey};\n"
        "let sk = EphemeralSecret::random();\n"
        "let shared = sk.diffie_hellman(&peer_pub);",
        "use ml_kem::{KemCore, MlKem768, kem::Encapsulate};  // the `ml-kem` crate (FIPS 203)\n"
        "let (dk, ek) = MlKem768::generate(&mut rng);\n"
        "let (ct, shared) = peer_ek.encapsulate(&mut rng).unwrap();\n"
        "// transitional hybrid: X25519MLKEM768 (concat the two shared secrets)"),
    ("node", "signature"): (
        "import { ed25519 } from '@noble/curves/ed25519';\n"
        "const sk = ed25519.utils.randomPrivateKey();\n"
        "const sig = ed25519.sign(msg, sk);",
        "import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';\n"
        "const { publicKey, secretKey } = ml_dsa65.keygen();\n"
        "const sig = ml_dsa65.sign(secretKey, msg);\n"
        "// transitional: dual-sign (Ed25519 + ML-DSA-65) until verifiers accept PQ"),
    ("node", "key-exchange"): (
        "import { x25519 } from '@noble/curves/ed25519';\n"
        "const shared = x25519.getSharedSecret(myPriv, peerPub);",
        "import { ml_kem768 } from '@noble/post-quantum/ml-kem';\n"
        "const { publicKey, secretKey } = ml_kem768.keygen();\n"
        "const { cipherText, sharedSecret } = ml_kem768.encapsulate(peerPub);\n"
        "// transitional hybrid: X25519MLKEM768"),
    ("go", "signature"): (
        "import \"crypto/ed25519\"\n"
        "pub, priv, _ := ed25519.GenerateKey(rand.Reader)\n"
        "sig := ed25519.Sign(priv, msg)",
        "import \"github.com/cloudflare/circl/sign/mldsa/mldsa65\"\n"
        "pub, priv, _ := mldsa65.GenerateKey(rand.Reader)\n"
        "sig := make([]byte, mldsa65.SignatureSize); mldsa65.SignTo(priv, msg, sig)\n"
        "// transitional: dual-sign (Ed25519 + ML-DSA-65)"),
    ("go", "key-exchange"): (
        "import \"crypto/ecdh\"\n"
        "c := ecdh.X25519(); sk, _ := c.GenerateKey(rand.Reader)\n"
        "shared, _ := sk.ECDH(peerPub)",
        "import \"crypto/mlkem\"  // Go 1.24+ (FIPS 203)\n"
        "dk, _ := mlkem.GenerateKey768()\n"
        "ct, shared := encapKey.Encapsulate()  // from the peer's encapsulation key\n"
        "// transitional hybrid: X25519MLKEM768"),
    ("java", "signature"): (
        "KeyPairGenerator g = KeyPairGenerator.getInstance(\"Ed25519\");\n"
        "Signature s = Signature.getInstance(\"Ed25519\");",
        "// Bouncy Castle PQC (org.bouncycastle.pqc), ML-DSA-65\n"
        "KeyPairGenerator g = KeyPairGenerator.getInstance(\"ML-DSA-65\", \"BCPQC\");\n"
        "Signature s = Signature.getInstance(\"ML-DSA-65\", \"BCPQC\");\n"
        "// transitional: dual-sign (Ed25519 + ML-DSA-65)"),
    ("java", "key-exchange"): (
        "KeyAgreement ka = KeyAgreement.getInstance(\"X25519\");",
        "// Bouncy Castle PQC (org.bouncycastle.pqc), ML-KEM-768\n"
        "KeyPairGenerator g = KeyPairGenerator.getInstance(\"ML-KEM-768\", \"BCPQC\");\n"
        "// encapsulate to the peer's ML-KEM public key; hybrid X25519MLKEM768 in transition"),
}


def snippet_for(language: str, usage_kind: str) -> tuple[str, str] | None:
    """(before, after) migration snippet for a (language, usage) pair, or None if unavailable."""
    return _SNIPPETS.get((language, usage_kind))
