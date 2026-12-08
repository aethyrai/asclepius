"""Fail-closed behaviour of ML-DSA-65 signing/verification (signing.py)."""

from __future__ import annotations

import sys

import pytest

from asclepius import signing

needs_backend = pytest.mark.skipif(not signing._backend_available(), reason="ML-DSA backend not installed")


@pytest.fixture
def no_backend(monkeypatch):
    # A None entry in sys.modules makes `import dilithium_py.ml_dsa` raise ImportError.
    monkeypatch.setitem(sys.modules, "dilithium_py", None)
    monkeypatch.setitem(sys.modules, "dilithium_py.ml_dsa", None)


def test_algorithm_is_ml_dsa_65():
    assert signing.ALGORITHM == "ML-DSA-65"


def test_available_false_without_backend(no_backend):
    assert signing._backend_available() is False


@pytest.mark.parametrize("op", [
    lambda: signing.keygen(),
    lambda: signing.sign(b"sk", b"msg"),
    lambda: signing.verify(b"pk", b"msg", b"sig"),
])
def test_missing_backend_raises_not_false(no_backend, op):
    # "cannot verify" must never look like a plain False/unsigned result to callers.
    with pytest.raises(signing.SignatureError, match="'verify' extra"):
        op()


class _RaisingBackend:
    @staticmethod
    def verify(pk, msg, sig):
        raise ValueError("malformed")


class _TruthyBackend:
    @staticmethod
    def verify(pk, msg, sig):
        return 1


def test_verify_backend_exception_is_false(monkeypatch):
    monkeypatch.setattr(signing, "available", lambda: True)
    monkeypatch.setattr(signing, "_dilithium", lambda: _RaisingBackend)
    assert signing.verify(b"pk", b"m", b"s") is False


def test_verify_coerces_to_bool(monkeypatch):
    monkeypatch.setattr(signing, "available", lambda: True)
    monkeypatch.setattr(signing, "_dilithium", lambda: _TruthyBackend)
    assert signing.verify(b"pk", b"m", b"s") is True


@needs_backend
def test_real_backend_rejects_tamper_wrong_key_and_garbage():
    pk, sk = signing.keygen()
    msg = b"id: t\nname: T\n"
    sig = signing.sign(sk, msg)
    assert signing.verify(pk, msg, sig) is True
    assert signing.verify(pk, msg + b" ", sig) is False                 # tampered message
    flipped = bytes([sig[0] ^ 1]) + sig[1:]
    assert signing.verify(pk, msg, flipped) is False                    # tampered signature
    other_pk, _ = signing.keygen()
    assert signing.verify(other_pk, msg, sig) is False                  # wrong key
    assert signing.verify(pk, msg, b"") is False                        # empty / truncated sig
    assert signing.verify(pk, msg, sig[:-1]) is False
    assert signing.verify(b"not-a-key", msg, sig) is False              # malformed key -> False, no crash
    assert signing.verify(sk, msg, sig) is False                        # secret key used as public key


@needs_backend
def test_keygen_sizes_match_ml_dsa_65():
    pk, sk = signing.keygen()
    assert len(pk) == 1952 and len(sk) == 4032          # FIPS 204 ML-DSA-65 parameter sizes
    assert len(signing.sign(sk, b"x")) == 3309
