"""Post-quantum pack signing/verification using ML-DSA (NIST FIPS 204).

A pack's root of trust must outlive the tool, so the signature scheme is post-quantum:
**ML-DSA-65** (~192-bit security). Verification is the common operation (every scan that
opts into `--require-signature`); signing is a maintainer operation.

Backend: `dilithium-py` — pure Python, no compiled deps, air-gap friendly. It is the only backend
today and is NOT constant-time: fine for verification (public data), but keep maintainer signing on
a trusted, offline machine. Shipped as the optional `verify` extra (and bundled in the `.pyz`).
"""

from __future__ import annotations

ALGORITHM = "ML-DSA-65"


class SignatureError(Exception):
    """No ML-DSA backend available, or a signing/verification operation failed."""


def _dilithium():
    from dilithium_py.ml_dsa import ML_DSA_65  # type: ignore

    return ML_DSA_65


def available() -> bool:
    try:
        import dilithium_py.ml_dsa  # type: ignore  # noqa: F401

        return True
    except ImportError:
        return False


def _require_backend():
    if not available():
        raise SignatureError(
            "ML-DSA support is not installed: install asclepius with its 'verify' extra (dilithium-py), "
            "or use the asclepius.pyz binary, which bundles it"
        )
    return _dilithium()


def keygen() -> tuple[bytes, bytes]:
    """Generate an ML-DSA-65 keypair. Returns (public_key, secret_key). Maintainer op."""
    pk, sk = _require_backend().keygen()
    return pk, sk


def sign(secret_key: bytes, message: bytes) -> bytes:
    """Sign message bytes with an ML-DSA-65 secret key. Maintainer op."""
    return _require_backend().sign(secret_key, message)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an ML-DSA-65 signature. Returns False on any verification failure.

    Raises SignatureError only if no backend is installed (so callers can't silently
    treat 'cannot verify' as 'unsigned-but-fine' — that's the fail-closed contract).
    """
    backend = _require_backend()
    try:
        return bool(backend.verify(public_key, message, signature))
    except Exception:
        return False
