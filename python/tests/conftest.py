import sys
from pathlib import Path

# Make the src-layout package importable without an editable install.
SRC = Path(__file__).resolve().parent.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import json  # noqa: E402
import os  # noqa: E402

import pytest  # noqa: E402


def _real_signer_info() -> "dict | None":
    """The `info` of the signer program of this install, before the tool's own check. None: no program.

    Two forms of the program, one suite: a development build needs ASCLEPIUS_DEV_SIGNER=1, and this
    file sets it only when the program that it found is one. With a release program the variable
    stays unset, so the suite then proves that the release path needs no variable.
    """
    from asclepius import _signerexec, signing

    located = signing._located()
    if located is None or not located[0].is_file():
        return None
    program = _signerexec.verified_bytes(located[0], located[1], ())
    code, out, err = _signerexec.run_program(program, ["info"], b"")
    assert code == 0, err
    return json.loads(out)


_REAL_SIGNER = _real_signer_info()
os.environ.pop("ASCLEPIUS_DEV_SIGNER", None)
if _REAL_SIGNER is not None and _REAL_SIGNER.get("release") is False:
    os.environ["ASCLEPIUS_DEV_SIGNER"] = "1"


def pytest_sessionstart(session):
    if _REAL_SIGNER is None and os.environ.get("ASCLEPIUS_REQUIRE_SIGNER") == "1":
        pytest.exit("ASCLEPIUS_REQUIRE_SIGNER=1 and this install has no signer program "
                    "(build one: sh scripts/build-signer.sh --dev python/src/asclepius/_bin)", returncode=1)


@pytest.fixture
def real_signer():
    """The info of the real signer program. A test that needs the program skips without one, and
    CI sets ASCLEPIUS_REQUIRE_SIGNER=1, which fails the run before the first test."""
    if _REAL_SIGNER is None:
        pytest.skip("this install has no signer program")
    return _REAL_SIGNER


@pytest.fixture
def keys(real_signer, tmp_path_factory):
    """A new key pair from the real signer program: (public key file, secret key file)."""
    from asclepius import signing

    directory = tmp_path_factory.mktemp("keys")
    signing.keygen(directory / "k.sec", directory / "k.pub")
    return directory / "k.pub", directory / "k.sec"
