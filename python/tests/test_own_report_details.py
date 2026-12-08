"""A report of the tool is own output for EVERY finding that the tool can report.

The key-material guard looks for a key inside a report file. It must not fire on the text of a
finding: the detail of the JSON Web Key rule holds the word "kty", and for some time each
attestation of a tree with a JWK was scanned as a normal file (review O1). The loop below runs over
each detail of the loaded pack, so a new rule whose text holds a guard word fails here."""
import copy
import json

import fake_signer
import pytest

from asclepius import cli, engine, ownreports, packs, report

PACK = packs.load_pack(packs.resolve_pack("pq-readiness"))
CTX = ownreports.context_for(PACK)
RSA = "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
JWK = '{"kty": "RSA", "n": "abc", "e": "AQAB"}\n'
DETAILS = sorted(CTX.known_details | ownreports._DETAIL_FIXED)


def _keys(tmp_path):
    sec, pub = tmp_path / "k.sec", tmp_path / "k.pub"
    assert cli.main(["keygen", "--secret-out", str(sec), "--public-out", str(pub)]) == 0
    return sec, pub


def _summary(tree, capsys):
    capsys.readouterr()
    assert cli.main(["pq-scan", str(tree), "--format", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    return [(f["detail"], f["location"]) for f in out["findings"]], out["coverage"]["own_reports_skipped"]


# --- part a: a real tree with a JSON Web Key --------------------------------------------------------
def test_a_tree_with_a_jwk_does_not_scan_its_own_reports(tmp_path, capsys):
    tree = tmp_path / "t"
    tree.mkdir()
    (tree / "jwk.json").write_text(JWK)
    sec, pub = _keys(tmp_path)
    before, skipped = _summary(tree, capsys)
    assert len(before) == 1 and "JSON Web Key" in before[0][0] and skipped["count"] == 0
    digests = []
    for _ in range(2):
        assert cli.main(["attest", str(tree), "--secret", str(sec), "--public", str(pub),
                         "-o", str(tree / "attestation.json")]) == 0
        digests.append(json.loads((tree / "attestation.json").read_text())["subject"]["content_digest"])
        capsys.readouterr()
        assert cli.main(["pq-scan", str(tree), "--format", "json"]) == 0
        (tree / "results.json").write_text(capsys.readouterr().out)
        after, skipped = _summary(tree, capsys)
        assert after == before
        assert {p.rsplit("/", 1)[1] for p in skipped["sample"]} == {
            "attestation.json", "attestation.cbom.json", "results.json"}
    assert digests[0] == digests[1]
    assert cli.main(["migrate", str(tree), "-o", str(tree / "plan")]) == 0
    assert cli.main(["dashboard", str(tree), "--build", str(tree / "dash"), "--no-open"]) == 0
    assert _summary(tree, capsys)[0] == before


# --- part b: each detail that the tool can report ---------------------------------------------------
@pytest.fixture(scope="module")
def real(tmp_path_factory):
    """A real attestation, scan result and CBOM of one tree, and the path of a file in it."""
    tree = tmp_path_factory.mktemp("each") / "t"
    tree.mkdir()
    (tree / "a.py").write_text(RSA)
    scanned = cli._pq_scan(PACK, str(tree))
    att = cli._attestation_dict(PACK, str(tree), None, None, prescanned=scanned, module=fake_signer.MODULE)
    res = cli._result_for(PACK, str(tree), scanned)
    cbom = json.loads(report.format_cbom(scanned[0]))
    for doc in (att, res, cbom):
        assert ownreports.report_kind(doc, CTX) is not None
    return tree, att, res, cbom


def test_the_loop_covers_the_rules_of_the_pack():
    assert len(DETAILS) >= 20 and any("JSON Web Key" in d for d in DETAILS)
    assert any("kty" in d for d in DETAILS)          # the case that broke: keep it in the loop


@pytest.mark.parametrize("detail", DETAILS)
def test_a_report_with_each_detail_is_own_output_as_a_file(real, detail):
    tree, att, res, cbom = real
    docs = {"attestation.json": copy.deepcopy(att), "results.json": copy.deepcopy(res),
            "attestation.cbom.json": copy.deepcopy(cbom)}
    docs["attestation.json"]["findings"][0]["detail"] = detail
    docs["results.json"]["findings"][0]["detail"] = detail
    component = docs["attestation.cbom.json"]["components"][0]
    component["name"] = report._algo_name(detail)
    component["properties"] = [p if p["name"] != "asclepius:detail" else {"name": p["name"], "value": detail}
                               for p in component["properties"]]
    try:
        for name, doc in docs.items():
            (tree / name).write_text(json.dumps(doc, indent=2))
        own = {p.rsplit("/", 1)[1] for p in ownreports.own_report_files(str(tree), None, CTX)}
        assert own == set(docs), detail
    finally:
        for name in docs:
            (tree / name).unlink(missing_ok=True)


def test_no_detail_and_no_fixed_sentence_holds_a_pem_header():
    from asclepius import frameworks, migrate, risk, texts

    assert not [d for d in DETAILS if "-----BEGIN" in d]
    for text in (texts.COVERAGE_NOTE, texts.SETTINGS_NOTE, texts.READINESS_CRITERION, risk.MEANING, risk.FORMULA,
                 frameworks.UNFILLED, *texts.EXCLUDED_CLASSES, *texts.SCANS):
        assert not ownreports._decoded_key_material(text), text
    for lang in migrate._EXT:
        assert not ownreports._decoded_key_material(migrate.scaffold_for(lang) or "")


# --- the guard still finds a key --------------------------------------------------------------------
@pytest.mark.parametrize("change", [
    lambda d: d.__setitem__("kty", "RSA"),                                        # a JWK member as a key
    lambda d: d["findings"][0].__setitem__("kty", "RSA"),
    lambda d: d["findings"][0].__setitem__("detail", '{"kty": "RSA", "n": "abc"}'),   # a JWK as a string
    lambda d: d["findings"][0].__setitem__("detail", "{'kty' : 'EC'}"),
    lambda d: d["findings"][0].__setitem__("detail", '{\\"kty\\": \\"RSA\\"}'),      # an escaped JWK text
    lambda d: d["findings"][0].__setitem__("detail", "-----BEGIN PRIVATE KEY-----"),
    lambda d: d["coverage"].__setitem__("note", "x -----BEGIN RSA PRIVATE KEY----- y"),
])
def test_a_report_that_holds_a_key_is_not_own_output(real, change):
    tree, att, _res, _cbom = real
    doc = copy.deepcopy(att)
    change(doc)
    assert ownreports._decoded_key_material(doc)
    path = tree / "attestation.json"
    try:
        path.write_text(json.dumps(doc, indent=2))
        assert ownreports.own_report_files(str(tree), None, CTX) == []
    finally:
        path.unlink(missing_ok=True)


def test_an_escaped_key_name_in_the_file_text_is_found(real):
    tree, att, _res, _cbom = real
    path = tree / "attestation.json"
    try:
        text = json.dumps(att, indent=2)
        path.write_text(text[:-2] + ',\n  "\\u006bty": "RSA"\n}')     # the member name with an escape
        assert json.loads(path.read_text())["kty"] == "RSA"
        assert ownreports.own_report_files(str(tree), None, CTX) == []
    finally:
        path.unlink(missing_ok=True)
    assert engine is not None


def test_the_guard_reads_the_word_in_prose_as_text():
    assert not ownreports._decoded_key_material("JWK kty RSA/EC and OKP(Ed25519/Ed448) are classical")
    assert not ownreports._decoded_key_material(["kty", {"a": "the kty member"}])
    assert ownreports._decoded_key_material({"a": [{"kty": 1}]})
    deep: list = []
    node = deep
    for _ in range(70):
        node.append([])
        node = node[0]
    assert ownreports._decoded_key_material(deep)            # deeper than any report of the tool


# --- the name of a CBOM component comes from its own details (review O3) ----------------------------
def test_a_cbom_component_name_must_be_the_name_of_each_of_its_details(real):
    _tree, _att, _res, cbom = real
    assert ownreports.report_kind(cbom, CTX) == "cbom"

    def with_component(change):
        doc = copy.deepcopy(cbom)
        change(doc["components"][0])
        return ownreports.report_kind(doc, CTX)

    assert with_component(lambda c: c.__setitem__("name", "CKM_RSA_PKCS")) is None          # another name
    assert with_component(lambda c: c.__setitem__("name", "RSA (Shor-breakable")) is None   # the old cut name
    assert with_component(lambda c: c.__setitem__(                                          # no detail at all
        "properties", [p for p in c["properties"] if p["name"] != "asclepius:detail"])) is None
    assert with_component(lambda c: c["properties"].append(                                 # a detail of another name
        {"name": "asclepius:detail", "value": "DSA signatures (Shor-breakable) — use ML-DSA"})) is None
    assert with_component(lambda c: c["properties"].append({"name": "asclepius:detail", "value": 7})) is None
    lib = {"type": "library", "name": "paramiko", "properties": [
        {"name": "asclepius:detail", "value": "paramiko (pypi) provides RSA, ECDSA"}]}
    assert ownreports._component_ok(lib, CTX) and not ownreports._component_ok({**lib, "name": "other"}, CTX)
    assert not ownreports._component_ok({"type": "library", "name": "paramiko", "properties": []}, CTX)
