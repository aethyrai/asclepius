"""A second implementation agrees with the signer program: the `cryptography` library (OpenSSL).

The signer program signs and `cryptography` verifies, and the reverse. A secret key file of
`asc keygen` gives the same public key in both. The call is the same on both sides: hedged signing,
the external interface, an empty context string.

`cryptography` is the second implementation, and no more: it is not the validated module, and the
tool does not import it for ML-DSA. The tests need a version with ML-DSA (48 or later).
"""
import json
import os
from pathlib import Path

import pytest

from asclepius import signing


@pytest.fixture
def mldsa():
    """The ML-DSA module of `cryptography`. Where CI requires the signer program, a library with no
    ML-DSA FAILS these tests: the cross check must run there, not skip."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa as module
    except ImportError as e:
        if os.environ.get("ASCLEPIUS_REQUIRE_SIGNER") == "1":
            pytest.fail(f"ASCLEPIUS_REQUIRE_SIGNER=1 and `cryptography` has no ML-DSA: {e}")
        pytest.skip("`cryptography` has no ML-DSA (it needs version 48 or later)")
    return module


def _accepts(mldsa, public: bytes, message: bytes, signature: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature

    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(public).verify(signature, message)
    except InvalidSignature:
        return False
    return True


def test_the_program_signs_and_the_second_implementation_verifies(keys, mldsa):
    public, secret = keys
    signature, _ = signing.sign(secret, b"the evidence")
    assert _accepts(mldsa, public.read_bytes(), b"the evidence", signature) is True
    assert _accepts(mldsa, public.read_bytes(), b"the evidence.", signature) is False


def test_the_second_implementation_signs_and_the_program_verifies(real_signer, mldsa, tmp_path):
    key = mldsa.MLDSA65PrivateKey.generate()
    public = tmp_path / "second.pub"
    public.write_bytes(key.public_key().public_bytes_raw())
    signature = key.sign(b"the evidence")
    assert len(signature) == signing.SIGNATURE_BYTES and public.stat().st_size == signing.PUBLIC_KEY_BYTES
    assert signing.verify(public, b"the evidence", signature) is True
    assert signing.verify(public, b"the evidence.", signature) is False


def test_the_key_file_is_the_seed_and_both_derive_the_same_public_key(keys, mldsa):
    """`asc keygen` writes the 32-byte seed. The second implementation makes the key pair from that
    seed and gets the public key that the signer program wrote. This test reads a throwaway key."""
    public, secret = keys
    seed = secret.read_bytes()
    assert len(seed) == signing.SECRET_KEY_BYTES
    assert mldsa.MLDSA65PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw() == public.read_bytes()


def test_an_old_public_key_still_verifies_an_old_signature(real_signer, tmp_path):
    """A public key and a signature of an earlier version have the same form (1952 and 3309 bytes).
    Only the secret key changed its form. The sample is a stored file: `what` and `made_with` in it
    say where it came from. It holds no secret key."""
    sample = json.loads((Path(__file__).parent / "old_signature.json").read_text())
    assert set(sample) == {"what", "made_with", "algorithm", "old_secret_key_bytes", "message", "public_key_hex",
                           "signature_hex"}
    assert sample["old_secret_key_bytes"] == signing.OLD_SECRET_KEY_BYTES and "dilithium-py" in sample["made_with"]
    public = tmp_path / "old.pub"
    public.write_bytes(bytes.fromhex(sample["public_key_hex"]))
    signature = bytes.fromhex(sample["signature_hex"])
    assert public.stat().st_size == signing.PUBLIC_KEY_BYTES and len(signature) == signing.SIGNATURE_BYTES
    assert signing.verify(public, sample["message"].encode(), signature) is True
    assert signing.verify(public, sample["message"].encode() + b"x", signature) is False


def test_the_cross_check_fails_where_the_signer_is_required_and_the_library_has_no_ml_dsa(tmp_path):
    """The rule of the fixture above, run for real: one cross test in a new pytest process where the
    import of the ML-DSA module fails."""
    import subprocess
    import sys

    blocker = tmp_path / "sitecustomize.py"
    blocker.write_text("import sys\nsys.modules['cryptography.hazmat.primitives.asymmetric.mldsa'] = None\n")
    args = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--no-cov", str(Path(__file__)),
            "-k", "test_the_second_implementation_signs_and_the_program_verifies"]
    environ = {**os.environ, "PYTHONPATH": f"{tmp_path}{os.pathsep}{os.environ.get('PYTHONPATH', '')}"}
    environ.pop("ASCLEPIUS_REQUIRE_SIGNER", None)
    optional = subprocess.run(args, capture_output=True, text=True, env=environ, cwd=tmp_path)
    if "no signer program" in optional.stdout:
        pytest.skip("this install has no signer program")
    assert optional.returncode == 0 and "1 skipped" in optional.stdout, optional.stdout
    required = subprocess.run(args, capture_output=True, text=True, cwd=tmp_path,
                              env={**environ, "ASCLEPIUS_REQUIRE_SIGNER": "1"})
    assert required.returncode == 1 and "has no ML-DSA" in required.stdout, required.stdout
