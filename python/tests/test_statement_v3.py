"""A signed statement names the module that signed it, and `asc verify` accepts no other statement.

The module block is the signer's own statement. It stops an honest build without the certified
module from a claim of the certificate. The output of `asc verify` says so.
"""
import copy
import json
from pathlib import Path

import fake_signer
import pytest

from asclepius import cli, ownreports, packs, signing

RELEASE_MODULE = {"name": "Go Cryptographic Module", "version": "v1.26.0", "build": "v1.26.0-cd900eea",
                  "certificate": "CMVP #5581", "fips140_enabled": True, "release": True,
                  "program": "asclepius-signer 0.2.0", "platform": "linux/amd64"}
DEV_MODULE = {**RELEASE_MODULE, "certificate": None, "release": False}


def _tree(tmp_path) -> Path:
    tree = tmp_path / "tree"
    tree.mkdir(exist_ok=True)
    (tree / "a.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n"
                               "rsa.generate_private_key(65537, 2048)\n")
    return tree


@pytest.fixture
def statement(keys, tmp_path):
    """A real signed statement: (the statement as a dict, its file, the public key file, the secret key file)."""
    public, secret = keys
    out = tmp_path / "attestation.json"
    assert cli.main(["attest", str(_tree(tmp_path)), "--secret", str(secret), "--public", str(public),
                     "-o", str(out)]) == 0
    return json.loads(out.read_text()), out, public, secret


def _resign(doc: dict, path: Path, secret: Path) -> None:
    """Write a changed statement with a VALID signature: the cases below are about what a statement
    says, not about a broken signature."""
    blob = json.dumps(doc, indent=2, sort_keys=True).encode()
    path.write_bytes(blob)
    Path(str(path) + ".sig").write_bytes(signing.sign(secret, blob)[0])


def test_a_statement_names_its_module_inside_the_signed_bytes(statement, real_signer, capsys):
    doc, path, public, _secret = statement
    assert doc["schema_version"] == "3"
    assert doc["signer"]["algorithm"] == "ML-DSA-65" and doc["signer"]["key_id"].startswith("sha256:")
    assert doc["signer"]["module"] == signing.module_block(real_signer)
    assert set(doc["signer"]["module"]) == set(RELEASE_MODULE)
    # the block is in the bytes that the signature covers: a change to it breaks the signature
    # (a change that differs from a release statement and from a development statement)
    changed = copy.deepcopy(doc)
    changed["signer"]["module"]["program"] = "asclepius-signer 9.9.9"
    path.write_text(json.dumps(changed, indent=2, sort_keys=True))
    assert cli.main(["verify", str(path), "--key", str(public)]) == 1
    assert "INVALID signature" in capsys.readouterr().err


def test_attest_says_which_module_signed(keys, real_signer, tmp_path, capsys):
    public, secret = keys
    assert cli.main(["attest", str(_tree(tmp_path)), "--secret", str(secret), "-o", str(tmp_path / "a.json")]) == 0
    err = capsys.readouterr().err
    assert "Go Cryptographic Module v1.26.0" in err and real_signer["module_build"] in err
    doc = json.loads((tmp_path / "a.json").read_text())
    assert "key_id" not in doc["signer"] and doc["signer"]["module"]["build"] == real_signer["module_build"]


def test_the_statement_must_name_the_program_that_signed_it(keys, tmp_path, monkeypatch, capsys):
    """The tool asks the program what it is, writes that into the statement, and then signs. If the
    program that signs gives other info than the statement holds, no evidence is written."""
    public, secret = keys
    real = signing.sign

    def another_program(secret_path, message):
        signature, info = real(secret_path, message)
        return signature, {**info, "module_build": "v9.9.9"}

    monkeypatch.setattr(signing, "sign", another_program)
    out = tmp_path / "out"
    out.mkdir()
    assert cli.main(["attest", str(_tree(tmp_path)), "--secret", str(secret), "-o", str(out / "a.json")]) == 2
    assert list(out.iterdir()) == [] and "is not the program that the statement names" in capsys.readouterr().err


def _case(doc: dict, case: str) -> dict:
    doc = copy.deepcopy(doc)
    doc["signer"]["module"] = dict(RELEASE_MODULE)                 # start from an accepted statement
    module = doc["signer"]["module"]
    if case == "schema-2":
        doc["schema_version"] = "2"
        doc["signer"] = {"algorithm": "ML-DSA-65"}
    elif case == "no-signer":
        del doc["signer"]
    elif case == "no-module":
        del doc["signer"]["module"]
    elif case == "module-not-an-object":
        doc["signer"]["module"] = "Go Cryptographic Module v1.26.0 (CMVP #5581)"
    elif case == "extra-key-in-module":
        module["note"] = "validated"
    elif case == "missing-key-in-module":
        del module["platform"]
    elif case == "unknown-build":
        module["build"] = "v1.26.0-00000000"
    elif case == "development":
        module.update(DEV_MODULE)
    elif case == "release-false-claims-certificate":
        module.update(DEV_MODULE, certificate="CMVP #5581")
    elif case == "the-module-version-as-the-build":
        module.update(build="v1.26.0")
    elif case == "development-with-the-module-version-as-the-build":
        module.update(DEV_MODULE, build="v1.26.0")
    elif case == "release-true-with-no-certificate":
        module.update(certificate=None)
    elif case == "certificate-of-another-build":
        module.update(certificate="CMVP #4407")
    elif case == "fips140-enabled-false":
        module.update(fips140_enabled=False)
    elif case == "another-algorithm":
        doc["signer"]["algorithm"] = "ML-DSA-44"
    elif case == "platform-outside-the-three":
        module.update(platform="windows/amd64")
    elif case == "another-module-name":
        module.update(name="OpenSSL FIPS Provider")
    elif case == "another-module-version":
        module.update(version="v1.0.0")
    elif case == "another-program":
        module.update(program="evil-signer 0.2.0")
    elif case == "release-is-not-a-boolean":
        module.update(release="true")
    return doc


REJECTED = ["schema-2", "no-signer", "no-module", "module-not-an-object", "extra-key-in-module",
            "missing-key-in-module", "unknown-build", "development", "release-false-claims-certificate",
            "the-module-version-as-the-build", "development-with-the-module-version-as-the-build",
            "release-true-with-no-certificate",
            "certificate-of-another-build", "fips140-enabled-false", "another-algorithm",
            "platform-outside-the-three", "another-module-name", "another-module-version", "another-program",
            "release-is-not-a-boolean"]


def test_verify_accepts_a_release_statement(statement, capsys):
    doc, path, public, secret = statement
    _resign(_case(doc, "accepted"), path, secret)
    assert cli._statement_refusal(_case(doc, "accepted"), dev_allowed=False) is None
    assert cli.main(["verify", str(path), "--key", str(public)]) == 0


@pytest.mark.parametrize("case", REJECTED)
def test_verify_rejects(case, statement, capsys):
    doc, path, public, secret = statement
    changed = _case(doc, case)
    reason = cli._statement_refusal(changed, dev_allowed=False)
    assert reason and "\n" not in reason
    _resign(changed, path, secret)
    capsys.readouterr()
    assert cli._verify_statement(path, changed, dev_allowed=False) == 1
    captured = capsys.readouterr()
    assert captured.out.strip() == "signature: valid, statement: NOT ACCEPTED"     # not the signature failed
    assert reason in captured.err and captured.err.startswith("FAIL: ") and "Traceback" not in captured.err


def test_verify_accepts_a_development_statement_only_with_the_variable(statement, monkeypatch, capsys):
    doc, path, public, secret = statement
    changed = _case(doc, "development")
    _resign(changed, path, secret)
    monkeypatch.delenv("ASCLEPIUS_DEV_SIGNER", raising=False)
    assert cli._statement_refusal(changed, dev_allowed=cli._dev_allowed()) == \
        "this statement is from a development build of the signer"
    for value in ("0", "true", ""):
        monkeypatch.setenv("ASCLEPIUS_DEV_SIGNER", value)
        assert cli._dev_allowed() is False
    monkeypatch.setenv("ASCLEPIUS_DEV_SIGNER", "1")
    assert cli._dev_allowed() is True and cli._statement_refusal(changed, dev_allowed=True) is None
    # the variable opens the development form only
    for case in REJECTED:
        if case != "development":
            assert cli._statement_refusal(_case(doc, case), dev_allowed=True), case


def test_verify_output_has_three_parts(statement, capsys):
    doc, path, public, _secret = statement
    capsys.readouterr()
    assert cli.main(["verify", str(path), "--key", str(public)]) == 0
    out = capsys.readouterr().out
    lines = out.strip().splitlines()
    module = doc["signer"]["module"]
    assert lines[0].startswith("OK: ") and "signature: valid" in out
    assert f"build {module['build']}" in out and module["platform"] in out and module["program"] in out
    assert "The module is the signer's own statement" in out
    assert "asclepius does not examine" in out
    if not module["release"]:
        assert "development build" in out and "CMVP" not in out


def test_exact_schema_of_a_v3_statement(statement):
    doc, path, _public, _secret = statement
    ctx = ownreports.context_for(packs.load_pack(packs.resolve_pack("pq-readiness")))
    assert ownreports._valid(doc, ownreports._ATTESTATION, ctx)
    for form in (RELEASE_MODULE, DEV_MODULE):
        good = copy.deepcopy(doc)
        good["signer"]["module"] = dict(form)
        assert ownreports._valid(good, ownreports._ATTESTATION, ctx), form
        for key in form:
            for hostile in ("-----BEGIN RSA PRIVATE KEY-----", "x" * 300, 7, ["a"], {"a": 1}):
                bad = copy.deepcopy(good)
                bad["signer"]["module"][key] = hostile
                assert not ownreports._valid(bad, ownreports._ATTESTATION, ctx), (key, hostile)


@pytest.mark.parametrize("case", REJECTED)
def test_the_exact_schema_agrees_with_verify(case, statement):
    """One rule for the module block: a statement that verify rejects is not the tool's own output,
    except a development statement, which is own output (the tool does not scan its test output)."""
    doc, _path, _public, _secret = statement
    ctx = ownreports.context_for(packs.load_pack(packs.resolve_pack("pq-readiness")))
    assert ownreports._valid(_case(doc, case), ownreports._ATTESTATION, ctx) is (case == "development")


def test_a_v2_statement_is_scanned(statement, tmp_path, capsys):
    """A statement of an earlier format is no longer the tool's own output. A finding inside it is a
    finding."""
    doc, _path, _public, _secret = statement
    tree = tmp_path / "scan"
    tree.mkdir()
    old = _case(doc, "schema-2")
    (tree / "attestation.json").write_text(json.dumps(old, indent=2, sort_keys=True))
    capsys.readouterr()
    assert cli.main(["pq-scan", str(tree), "--format", "json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["findings"] and all("attestation.json" in f["location"] for f in result["findings"])
    assert result["coverage"]["own_reports_skipped"]["count"] == 0


def test_a_stand_in_cannot_write_a_statement_with_another_module(keys, tmp_path, monkeypatch, capsys):
    """The module block comes from the checked info of the program, and from nothing else."""
    monkeypatch.delenv("ASCLEPIUS_DEV_SIGNER", raising=False)
    program, digest = fake_signer.make(tmp_path / "fake", info={"module_build": "v1.26.0-00000000"})
    monkeypatch.setattr(signing, "_located", lambda: (program, digest))
    out = tmp_path / "out"
    out.mkdir()
    assert cli.main(["attest", str(_tree(tmp_path)), "--secret", str(keys[1]), "-o", str(out / "a.json")]) == 2
    assert list(out.iterdir()) == []


# --- one file, one kind: the content decides, and each other file is not accepted ---------------------
PACK_TEXT = 'id: custom\nname: c\ncrypto_indicators:\n  - {id: md5, name: MD5, patterns: ["md5"]}\n'
PACK_KEYS = {"id": "custom", "name": "c", "crypto_indicators": [{"id": "md5", "name": "MD5", "patterns": ["md5"]}]}


def _old(doc: dict, **changes) -> dict:
    """A statement of an earlier format: no module. Then one change to it."""
    old = copy.deepcopy(doc)
    old["schema_version"] = "2"
    del old["signer"]
    for key, value in changes.items():
        if value is ...:
            old.pop(key, None)
        else:
            old[key] = value
    return old


NOT_A_KIND = {
    "another-type": lambda d: _old(d, type="pq-readiness-attestation-v2"),
    "type-null": lambda d: _old(d, type=None),
    "no-type": lambda d: _old(d, type=...),
    "type-in-another-case": lambda d: _old(d, type="PQ-readiness-attestation"),
    "inside-a-list": lambda d: [_old(d)],
    "a-current-statement-with-another-type": lambda d: {**d, "type": "other"},
    "a-statement-with-the-keys-of-a-pack": lambda d: {
        **_old(d, type=...), **PACK_KEYS},
    "a-pack-with-one-key-of-a-statement": lambda d: {**PACK_KEYS, "quantum_ready": True},
}


@pytest.mark.parametrize("case", sorted(NOT_A_KIND))
def test_verify_does_not_accept_a_file_that_is_no_pack_and_no_accepted_statement(case, statement, capsys):
    """The file does not choose the rule that judges it. A statement with a changed `type` field is
    not a rule pack: it gets exit 1, and a gate that reads the exit code of `asc verify` stops."""
    doc, path, public, secret = statement
    changed = NOT_A_KIND[case](doc)
    _resign(changed, path, secret)
    capsys.readouterr()
    assert cli.main(["verify", str(path), "--key", str(public)]) == 1
    captured = capsys.readouterr()
    assert "signature: valid" in captured.out and "NOT ACCEPTED" in captured.out
    assert "is not a rule pack and not a statement that this version accepts" in captured.err
    assert "OK:" not in captured.out
    ctx = ownreports.context_for(packs.load_pack(packs.resolve_pack("pq-readiness")))
    assert ownreports.report_kind(changed, ctx) != "attestation"        # the exact schema agrees


@pytest.mark.parametrize("text", ["id: t\nname: T\n", "hello\n", "[1, 2]\n", "{}\n", "a: b\n"])
def test_verify_does_not_accept_a_signed_file_that_is_not_a_pack(text, keys, tmp_path, capsys):
    public, secret = keys
    f = tmp_path / "f.yaml"
    f.write_text(text)
    assert cli.main(["sign", str(f), "--secret", str(secret)]) == 0
    capsys.readouterr()
    assert cli.main(["verify", str(f), "--key", str(public)]) == 1
    assert "is not a rule pack" in capsys.readouterr().err


def test_verify_accepts_a_signed_rule_pack(keys, tmp_path, capsys):
    public, secret = keys
    pack = tmp_path / "custom.yaml"
    pack.write_text(PACK_TEXT)
    assert cli.main(["sign", str(pack), "--secret", str(secret)]) == 0
    capsys.readouterr()
    assert cli.main(["verify", str(pack), "--key", str(public)]) == 0
    out = capsys.readouterr().out
    assert out.startswith("OK: ") and "valid ML-DSA-65 signature" in out and "module" not in out.lower()
    assert cli.main(["verify", "pq-readiness", "--key", str(public)]) == 1       # the bundled pack is not signed


def test_a_refused_statement_says_so_on_standard_output_too(statement, capsys):
    """A person who reads standard output only must not read "valid" and stop."""
    doc, path, public, secret = statement
    _resign(_case(doc, "schema-2"), path, secret)
    capsys.readouterr()
    assert cli.main(["verify", str(path), "--key", str(public)]) == 1
    out = capsys.readouterr().out.strip().splitlines()
    assert out == ["signature: valid, statement: NOT ACCEPTED"]


def test_signed_evidence_always_names_a_module(keys, tmp_path, monkeypatch):
    """`_attestation_dict` can build a view with no signer block, for a screen. The path that signs
    cannot: it takes the module from the checked info of the program."""
    seen = []
    real = cli._attestation_dict

    def watch(*args, **kwargs):
        seen.append(kwargs.get("module"))
        return real(*args, **kwargs)

    monkeypatch.setattr(cli, "_attestation_dict", watch)
    pack = packs.load_pack(packs.resolve_pack("pq-readiness"))
    attestation, _blob, _sig, _cbom = cli._signed_evidence(pack, str(_tree(tmp_path)), None, None, str(keys[1]),
                                                           "c.json")
    assert seen == [signing.module_block(signing.signer_info())] and attestation["signer"]["module"] == seen[0]


def test_the_rule_for_a_pack_does_not_follow_a_schema_from_the_environment(keys, tmp_path, monkeypatch, capsys):
    """ASCLEPIUS_SCHEMA names another schema file for the validation of a pack. It must not widen what
    `asc verify` accepts as a rule pack."""
    public, secret = keys
    hybrid = tmp_path / "h.yaml"
    hybrid.write_text(PACK_TEXT + "quantum_ready: true\nsummary: {quantum_vulnerable: 0}\n")
    schema = json.loads(packs.find_schema_path().read_text())
    schema["properties"].update(quantum_ready={}, summary={})
    wide = tmp_path / "wide.schema.json"
    wide.write_text(json.dumps(schema))
    assert cli.main(["sign", str(hybrid), "--secret", str(secret)]) == 0
    for name in (None, str(wide)):
        monkeypatch.delenv("ASCLEPIUS_SCHEMA", raising=False)
        if name:
            monkeypatch.setenv("ASCLEPIUS_SCHEMA", name)
        capsys.readouterr()
        assert cli.main(["verify", str(hybrid), "--key", str(public)]) == 1, name
        assert "is not a rule pack" in capsys.readouterr().err


def test_verify_judges_the_bytes_that_the_signature_covers(statement, tmp_path, monkeypatch, capsys):
    """The tool reads the file ONE time (CWE-367). A file that changes after that read is judged on
    the bytes that were verified: a signed rule pack that turns into a statement stays a rule pack."""
    doc, _path, public, secret = statement
    target = tmp_path / "custom.yaml"
    target.write_text(PACK_TEXT)
    assert cli.main(["sign", str(target), "--secret", str(secret)]) == 0
    later = json.dumps(_case(doc, "accepted"), indent=2, sort_keys=True).encode()
    real_read = Path.read_bytes
    reads = []

    def read_then_swap(self):
        data = real_read(self)
        if self == target:
            reads.append(len(data))
            target.write_bytes(later)             # another process writes the file during the run
        return data

    monkeypatch.setattr(Path, "read_bytes", read_then_swap)
    real_text = Path.read_text
    monkeypatch.setattr(Path, "read_text", lambda self, *a, **k: (
        reads.append("text") if self == target else None) or real_text(self, *a, **k))
    capsys.readouterr()
    assert cli.main(["verify", str(target), "--key", str(public)]) == 0
    out = capsys.readouterr().out
    assert reads == [len(PACK_TEXT)]                                  # one read, and it is the pack
    assert out.startswith("OK: ") and "signer, as the statement says" not in out


def test_the_cbom_check_uses_the_verified_statement(statement, monkeypatch, capsys):
    doc, path, public, _secret = statement
    cbom = Path(str(path).replace(".json", ".cbom.json"))
    real_read = Path.read_bytes
    reads = []
    monkeypatch.setattr(Path, "read_bytes", lambda self: (reads.append(self) if self == path else None)
                        or real_read(self))
    assert cli.main(["verify", str(path), "--key", str(public), "--cbom", str(cbom)]) == 0
    assert reads == [path] and "matches the signed hash" in capsys.readouterr().out


# --- one rule for the module block, in Python and in the page ---------------------------------------------
CASES = json.loads((Path(__file__).parent / "fixtures" / "module-cases.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", CASES, ids=[c["case"] for c in CASES])
def test_module_form_on_the_shared_table(case):
    """web/integrity.js reads the same table (tests/web/integrity.test.mjs): the tool and the page judge
    a module block the same way."""
    form, _reason = signing.module_form(case["module"])
    assert (form or "unknown") == case["state"]


@pytest.mark.parametrize("program", ["asclepius-signer ٠.٢.٠", "asclepius-signer ０.２.０", "asclepius-signer 0.².0"])
def test_a_program_text_with_other_digits_is_refused_everywhere(program, statement, capsys):
    """Python's \\d matches each Unicode decimal digit. The real program prints 0 to 9 only."""
    doc, path, public, secret = statement
    changed = _case(doc, "accepted")
    changed["signer"]["module"]["program"] = program
    assert signing.module_form(changed["signer"]["module"])[0] is None
    _resign(changed, path, secret)
    capsys.readouterr()
    assert cli.main(["verify", str(path), "--key", str(public)]) == 1
    ctx = ownreports.context_for(packs.load_pack(packs.resolve_pack("pq-readiness")))
    assert not ownreports._valid(changed, ownreports._ATTESTATION, ctx)


def test_each_pattern_of_the_exact_schemas_takes_ascii_digits_only():
    """A schema of the tool's own output accepts what the tool writes. The tool writes 0 to 9."""
    for name, pattern in ownreports._RE.items():
        assert "\\d" not in pattern.pattern, name
    for pattern in (ownreports._FILE_LINE, ownreports._COUNTED, signing._PROGRAM_TEXT):
        assert "\\d" not in pattern.pattern, pattern.pattern
    source = (Path(ownreports.__file__)).read_text()
    assert "\\d" not in source
