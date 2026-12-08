"""A second implementation agrees with the signer program: dilithium-py, a development dependency.

Go signs and dilithium-py verifies, and the reverse. The call is the same on both sides: hedged
signing, the external interface, an empty context string.
"""
import pytest

from asclepius import signing

dilithium = pytest.importorskip("dilithium_py.ml_dsa")
ML_DSA_65 = dilithium.ML_DSA_65


def test_go_signs_and_dilithium_verifies(keys):
    public, secret = keys
    signature, _ = signing.sign(secret, b"the evidence")
    assert ML_DSA_65.verify(public.read_bytes(), b"the evidence", signature) is True
    assert ML_DSA_65.verify(public.read_bytes(), b"the evidence.", signature) is False


def test_dilithium_signs_and_go_verifies(real_signer, tmp_path):
    pk, sk = ML_DSA_65.keygen()
    public = tmp_path / "py.pub"
    public.write_bytes(pk)
    signature = ML_DSA_65.sign(sk, b"the evidence")
    assert signing.verify(public, b"the evidence", signature) is True
    assert signing.verify(public, b"the evidence.", signature) is False


def test_an_old_public_key_still_verifies_an_old_signature(real_signer, tmp_path):
    """A public key and a signature of an earlier version have the same form (1952 and 3309 bytes).
    Only the secret key changed its form."""
    pk, sk = ML_DSA_65.keygen()
    assert len(pk) == 1952 and len(sk) == 4032
    (tmp_path / "old.pub").write_bytes(pk)
    old_signature = ML_DSA_65.sign(sk, b"a rule pack of last year")
    assert len(old_signature) == 3309
    assert signing.verify(tmp_path / "old.pub", b"a rule pack of last year", old_signature) is True
