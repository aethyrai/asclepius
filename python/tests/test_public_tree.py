"""The public tree: Apache-2.0, version 0.3.0, honest limits in the README, no internal material."""
import re
import subprocess
import sys
from pathlib import Path

import pytest

import asclepius
from asclepius import mitigation

ROOT = Path(__file__).resolve().parents[2]
VERSION = "0.3.0"   # RELEASING.md lists each file that holds it
FORBIDDEN = ["Proprietary", "All rights reserved", "and confidential", "psam", "SBIR",
             "COMPETITIVE-LANDSCAPE", "our repos", "our own repos", "estate recall review",
             "hades", "shai-hulud", "sandworm", "licensing@"]
# files that must NAME the forbidden words to search for them
_EXEMPT = {"python/tests/test_public_tree.py", "scripts/export-public.sh"}


def _export_ignored() -> list[str]:
    """Paths that `git archive` leaves out (.gitattributes `export-ignore`): not in the public tree.
    The settings file is itself not exported, so an exported tree has none and nothing is private."""
    attributes = ROOT / ".gitattributes"
    if not attributes.is_file():
        return []
    return [ln.split()[0] for ln in attributes.read_text().splitlines() if ln.strip().endswith("export-ignore")]


def _public_files():
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    private = _export_ignored()
    return [ROOT / p for p in out.splitlines()
            if p not in _EXEMPT and not any(p == x or p.startswith(x + "/") for x in private)]


def test_no_internal_or_proprietary_text():
    # "Non-Proprietary Security Policy" is the title of a public NIST document (docs/standards/).
    bad = [(str(p.relative_to(ROOT)), w) for p in _public_files() if p.is_file()
           for w in FORBIDDEN if w.lower() in p.read_text(errors="ignore").lower().replace("non-proprietary", "")]
    assert bad == []


def test_license_is_apache_2():
    text = (ROOT / "LICENSE").read_text()
    assert "Apache License" in text and "Version 2.0, January 2004" in text
    assert "TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION" in text
    assert (ROOT / "NOTICE").read_text().startswith("asclepius\nCopyright 2026 Aethyr Research")
    notice = (ROOT / "NOTICE").read_text()   # each third-party work in the tree: the two dashboard fonts
    for line in ("Copyright 2020-2024 The Atkinson Hyperlegible Next Project",
                 "Copyright 2020-2024 The Atkinson Hyperlegible Mono Project",
                 "SIL Open Font License,\nVersion 1.1 (python/src/asclepius/web/OFL.txt)", "reserve no font\nname"):
        assert line in notice, line
    for name in ("LICENSE", "NOTICE"):
        assert (ROOT / "python" / name).read_text() == (ROOT / name).read_text()


@pytest.mark.skipif(sys.version_info < (3, 11), reason="tomllib needs Python 3.11")
def test_metadata_says_apache_and_the_version():
    import tomllib

    for f in ("python/pyproject.toml", "pyproject.toml"):
        p = tomllib.loads((ROOT / f).read_text())["project"]
        assert p["license"] == "Apache-2.0" and p["version"] == VERSION, f
        fonts = "src/asclepius/web/OFL.txt" if f == "python/pyproject.toml" else "python/src/asclepius/web/OFL.txt"
        assert set(p["license-files"]) == {"LICENSE", "NOTICE", fonts}   # OFL.txt: the bundled fonts
        assert "Development Status :: 4 - Beta" in p["classifiers"]
        assert not [c for c in p["classifiers"] if c.startswith("License ::")]
    cargo = tomllib.loads((ROOT / "asclepius-core" / "Cargo.toml").read_text())["package"]
    assert cargo["version"] == VERSION and cargo["license"] == "Apache-2.0"
    core = tomllib.loads((ROOT / "asclepius-core" / "pyproject.toml").read_text())["project"]
    assert core["version"] == VERSION
    assert 'licenses="Apache-2.0"' in (ROOT / "Dockerfile").read_text()


def test_the_package_reports_the_version():
    assert asclepius.__version__ == VERSION


def test_security_md_has_a_contact_address():
    section = (ROOT / "SECURITY.md").read_text().split("Reporting a vulnerability", 1)[1]
    assert re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", section)


def test_readme_states_the_limits():
    r = (ROOT / "README.md").read_text()
    for s in ("is not signed", "declared dependencies",
              "archive contents", "Apache-2.0", "SHA256SUMS", "gh attestation verify",
              "years past the federal migration deadline", "omb-m-26-15", "--require-signature"):
        assert s in r, s
    assert "validation-backed" not in r
    for removed in ("asc scan", "asc compile", "asc import", "asc update", "bin/asc.sh"):
        assert removed not in r, removed


CLAIM = ("asclepius signs and verifies with the Go Cryptographic Module v1.26.0 (FIPS 140-3 certificate #5581), "
         "built from the certified source archive. The program refuses to work when FIPS 140-3 mode is off. A "
         "certificate holds on a tested or vendor-affirmed operational environment. asclepius does not examine your "
         "environment.")
MERGE_RULE = ("While the project has one maintainer, a change by the maintainer merges when all checks pass. A change "
              "by a contributor is reviewed by the maintainer. When a second maintainer joins, each change needs the "
              "approval of a maintainer who is not its author.")


def _flat(name: str) -> str:
    return " ".join((ROOT / name).read_text().split())


def test_the_documents_state_the_claim_and_its_limit():
    """The claim about the signing module has ONE wording, and each document that makes it also gives
    its limits: the signer's own statement, the platforms, the key file, the rule pack signature."""
    readme, security = _flat("README.md"), _flat("SECURITY.md")
    for name in ("README.md", "SECURITY.md", "python/README.md"):
        assert CLAIM in _flat(name), name
    # no document names the earlier library as the signer, and no document offers the removed extra
    for name in ("README.md", "SECURITY.md", "python/README.md", "docs/ROADMAP.md", "RELEASING.md"):
        text = _flat(name)
        assert "The signer is `dilithium-py`" not in text and "[verify" not in text, name
    # the module block is the signer's own statement, and the proof for a third party is the release
    for text in (readme, security):
        assert "the signer's own statement" in text
    assert "does not stop a person who builds a changed signer" in readme
    assert "`SHA256SUMS`" in readme and "gh attestation verify" in readme
    # the platforms, and what an install without the program does
    for platform in ("Linux on x86-64", "Linux on ARM64", "macOS 13 or later on Apple silicon"):
        assert platform in readme, platform
    assert "Windows" in readme and "Intel" in readme and "exit 2" in readme and "macOS 12 and earlier" in readme
    assert "py3-none-any" not in readme and "py3-none-any" not in _flat("RELEASING.md")
    assert "macOS 13 or later" in " ".join((ROOT / "docs" / "standards" /
                                            "cmvp-5581-go-cryptographic-module.md").read_text().split())
    assert "A scan needs no signer" in readme
    # the key file, and a key of an earlier version
    assert "The key file is yours to protect" in security and "externally loaded" in security
    assert "4,032 bytes" in readme and "run `asc keygen` again" in readme
    # a statement of an earlier format, and a signature of a rule pack
    assert 'A statement of format "2"' in readme and "is not accepted" in readme
    assert "says nothing about the module that made it" in readme
    # the sentence on format "2" is true for a statement with a changed `type` field too: the table
    # NOT_A_KIND in test_statement_v3.py runs `asc verify` on each such file and requires exit 1
    assert "A signed file that is neither gives exit 1, also when its signature is valid" in readme
    assert "For a statement, `asc verify` prints three things" in readme
    review = _flat("CONTRIBUTING.md").split("## Review and merge")[1].split("## ")[0]
    assert "A maintainer reviews each pull request of a contributor." in review
    assert "A maintainer reviews each pull request." not in review       # it would contradict the merge rule
    assert "Each change needs a review" not in (ROOT / ".github" / "CODEOWNERS").read_text()
    assert "TMPDIR" in readme and "noexec" in readme
    log = _flat("CHANGELOG.md")
    assert "the project no longer uses that library" in log
    # no file names the earlier library as a dependency, in the package metadata or in the lock file
    for name in ("python/pyproject.toml", "pyproject.toml", "python/uv.lock", "scripts/binary-constraints.txt",
                 "scripts/build-binary.sh", ".github/workflows/release.yml", ".github/workflows/ci.yml"):
        assert "dilithium" not in (ROOT / name).read_text().lower(), name
    for text in ("asclepius-signer", "CMVP #5581", '`schema_version` "3"', "The extra `verify` is removed",
                 "4,032 bytes", "`asc dashboard --build`"):
        assert text in log, text
    roadmap = _flat("docs/ROADMAP.md")
    assert "A signer for Windows" in roadmap and "A signer for Intel Macs" in roadmap
    assert "A signer with a validation certificate" not in roadmap
    contributing = _flat("CONTRIBUTING.md")
    assert MERGE_RULE in contributing and MERGE_RULE in _flat("GOVERNANCE.md")
    assert "The coverage gate needs the signer program" in contributing
    # the release of each platform: each sentence has its behaviour test in test_release_workflow.py,
    # test_wheel.py and test_binary.py
    assert "Pin the Action to a release tag, or to the full commit SHA of a release tag" in readme
    assert "a person who can replace a file of the release cannot give you another program" in readme
    assert "The pre-commit hook (`.pre-commit-hooks.yaml`) installs the tool from the source tree, so it scans" \
        in readme
    assert "The image is for linux/amd64" in readme and "signer program of that platform" in readme
    releasing = _flat("RELEASING.md")
    for text in ("signer/release-sha256.txt", "scripts/release-gate.py", "installs it with pip and with uv",
                 "signs in it, and then pushes it", "PyPI gets the three wheels and the source archive",
                 "The job does not build the files again", "gh attestation verify",
                 "publish to PyPI after the switch to public"):
        assert text in releasing, text


def test_rust_advice_uses_public_crates():
    assert "ml-dsa" in mitigation.snippet_for("rust", "signature")[1]
    assert "ml-kem" in mitigation.snippet_for("rust", "key-exchange")[1]


def test_the_removed_strategy_document_is_gone_and_the_template_exists():
    assert not (ROOT / "docs" / "COMPETITIVE-LANDSCAPE.md").exists()
    template = ROOT / "python" / "src" / "asclepius" / "data" / "packs" / "TEMPLATE.yaml"
    assert template.is_file()
    from asclepius import packs

    listed = [p.name for p in packs.list_builtin_packs()]
    assert "TEMPLATE.yaml" not in listed and "pq-readiness.yaml" in listed


def test_the_changelog_has_one_entry_for_each_release():
    c = (ROOT / "CHANGELOG.md").read_text()
    assert re.findall(r"^## \[?(\d+\.\d+\.\d+)", c, re.M) == [VERSION, "0.2.1", "0.2.0"]
    assert "SSH classical key exchange" in c          # the removed rule names, for policy files (L8)


_PROCESS_PATTERNS = [r"\(#\d+", r"\bTask \d+\b", r"\breview \d+\b", r"\bmoat\b", r"Team plan", r"\bSCIF\b"]


def test_no_private_issue_number_or_internal_process_word():
    """A public reader cannot open a private issue, and has no "review 3" and no "Task 9"."""
    bad = []
    for p in _public_files():
        if p.is_file() and not p.is_symlink() and p.suffix != ".lock":
            text = p.read_text(errors="ignore")
            bad += [(str(p.relative_to(ROOT)), pat) for pat in _PROCESS_PATTERNS if re.search(pat, text)]
    assert bad == []


_DCO_SHA256 = "bd21114d8f3086d79bfd3929fc2043b4acf7575d74d92ee2f486032da1463e77"


# --- the collaboration rules ----------------------------------------------------------------------
_COLLAB = ["CONTRIBUTING.md", "CODE_OF_CONDUCT.md", "SUPPORT.md", "SECURITY.md", "GOVERNANCE.md", "MAINTAINERS.md",
           "RELEASING.md", "DCO", ".github/CODEOWNERS", ".github/PULL_REQUEST_TEMPLATE.md",
           ".github/ISSUE_TEMPLATE/config.yml", ".github/ISSUE_TEMPLATE/wrong-finding.yml",
           ".github/ISSUE_TEMPLATE/missing-finding.yml", ".github/ISSUE_TEMPLATE/new-rule.yml",
           ".github/ISSUE_TEMPLATE/question.yml"]


def test_each_collaboration_file_exists_and_contributing_links_the_documents():
    for name in _COLLAB:
        assert (ROOT / name).is_file(), name
    contributing = (ROOT / "CONTRIBUTING.md").read_text()
    for name in ("CODE_OF_CONDUCT.md", "GOVERNANCE.md", "MAINTAINERS.md", "SUPPORT.md", "SECURITY.md",
                 "RELEASING.md", "DCO"):
        assert f"]({name})" in contributing, name


def test_the_sign_off_rule_has_the_unchanged_dco_text_and_a_ci_check():
    import hashlib

    dco = (ROOT / "DCO").read_text()
    assert dco.startswith("Developer Certificate of Origin\nVersion 1.1\n")
    assert "changing it is not allowed" in dco
    # the text of developercertificate.org, 2026-12-07 (whitespace normalised)
    assert hashlib.sha256(" ".join(dco.split()).encode()).hexdigest() == _DCO_SHA256
    contributing = (ROOT / "CONTRIBUTING.md").read_text()
    assert "git commit -s" in contributing and "Signed-off-by:" in contributing
    assert "There is no contributor licence agreement" in contributing
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert "Signed-off-by" in ci and "github.event_name == 'pull_request'" in ci


def test_the_code_of_conduct_is_the_contributor_covenant_with_a_contact():
    coc = (ROOT / "CODE_OF_CONDUCT.md").read_text()
    assert coc.startswith("\n# Contributor Covenant Code of Conduct") or coc.startswith("# Contributor Covenant")
    assert "version 2.1" in coc and "INSERT CONTACT METHOD" not in coc
    assert re.search(r"reported to the community leaders responsible for enforcement at [\w.+-]+@[\w-]+\.\w+", coc)


def test_the_ai_rule_is_stated_for_all_contributors():
    text = " ".join((ROOT / "CONTRIBUTING.md").read_text().split())
    assert "You can use AI tools" in text and "You are the author" in text
    assert "does not require a note about AI tools, and it does not forbid one" in text


def test_code_owners_and_maintainers_name_a_team_not_a_person():
    owners = [ln.split() for ln in (ROOT / ".github" / "CODEOWNERS").read_text().splitlines()
              if ln.strip() and not ln.startswith("#")]
    assert owners and all(re.fullmatch(r"@[\w-]+/[\w-]+", o) for line in owners for o in line[1:])
    team = owners[0][1]
    assert team in (ROOT / "MAINTAINERS.md").read_text()


def test_governance_agrees_with_the_rules_for_rules_and_controls():
    gov = (ROOT / "GOVERNANCE.md").read_text()
    assert "docs/standards/README.md" in gov and "docs/writing-packs.md" in gov
    assert "primary document" in gov and "positive and negative fixtures" in gov
    assert "Before you change a value in the code" in (ROOT / "docs" / "standards" / "README.md").read_text() \
        or "primary" in (ROOT / "docs" / "standards" / "README.md").read_text().lower()


def test_security_states_the_supported_versions_and_the_response_time():
    sec = (ROOT / "SECURITY.md").read_text()
    assert "## Supported versions" in sec and "## Response times" in sec and "Five working days" in sec


def test_the_release_rules_match_the_workflow():
    rel = (ROOT / "RELEASING.md").read_text()
    wf = (ROOT / ".github" / "workflows" / "release.yml").read_text()
    assert "manual" in rel and "pypi" in rel and "github.event_name == 'workflow_dispatch'" in wf
    assert "environment: pypi" in wf and "latest" in rel


def test_the_issue_forms_are_valid_yaml_with_required_fields():
    import yaml

    for name in ("wrong-finding", "missing-finding", "new-rule", "question"):
        form = yaml.safe_load((ROOT / ".github" / "ISSUE_TEMPLATE" / f"{name}.yml").read_text())
        assert form["name"] and form["description"] and len(form["body"]) >= 3, name
    config = yaml.safe_load((ROOT / ".github" / "ISSUE_TEMPLATE" / "config.yml").read_text())
    assert config["blank_issues_enabled"] is False


DEFAULT_BRANCH = "main"


def test_each_repository_link_uses_the_default_branch_and_a_person_can_ask_a_question():
    """A link to a file of the repository names a branch. A wrong branch name is a dead link."""
    bad = []
    for p in _public_files():
        if p.is_file() and not p.is_symlink() and p.suffix in (".md", ".yml", ".yaml", ".json", ".toml", ""):
            for branch in re.findall(r"github\.com/aethyrai/asclepius/(?:blob|tree|raw)/([\w.\-]+)/",
                                     p.read_text(errors="ignore")):
                if branch != DEFAULT_BRANCH:
                    bad.append((str(p.relative_to(ROOT)), branch))
    assert bad == []
    assert "Question" in (ROOT / "SUPPORT.md").read_text()
    assert "discussion" not in (ROOT / "SUPPORT.md").read_text().lower()


def test_the_sign_off_check_compares_the_line_with_the_commit_author():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert "%an <%ae>" in ci and 'grep -qxF "Signed-off-by: $author"' in ci
    # text from a commit never goes into a `::error::` workflow command
    assert not [ln for ln in ci.splitlines() if "::error::" in ln and "$author" in ln]
    assert "the name and the address of the commit author" in " ".join(
        (ROOT / "CONTRIBUTING.md").read_text().split())


def test_the_pull_request_template_has_no_relative_link():
    assert "](../" not in (ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md").read_text()


def test_the_documents_state_the_coverage_block_of_a_result():
    readme = " ".join((ROOT / "README.md").read_text().split())
    assert "Each JSON result has a `coverage` block" in readme and "the same block as the signed attestation" in readme
    assert "A result file of an earlier build has a `scope` key" in readme
    log = " ".join((ROOT / "CHANGELOG.md").read_text().split())
    assert "`coverage`" in log and "`unreadable`" in log and "`scope`" in log


def test_the_documents_state_what_migrate_writes():
    readme = " ".join((ROOT / "README.md").read_text().split())
    for name in ("`migration.json`", "`MIGRATION_PLAN.md`", "`scaffold/`"):
        assert name in readme, name
    assert "The tool builds the plan one time, as data" in readme
    guide = " ".join((ROOT / "docs" / "PQ-MIGRATION-PLAN.md").read_text().split())
    assert "`migration.json`" in guide and "one source" in guide
    log = " ".join((ROOT / "CHANGELOG.md").read_text().split())
    assert "`migration.json`" in log and "is not clean" in log


_KEY_IN = re.compile(r"--(?:secret|public|key)\s+(\S+)")
_KEY_OUT = re.compile(r"--(?:secret|public)-out\s+(\S+)")


def _key_files_read_before_made(text: str) -> list[str]:
    """Each key file that an `asc` line of a code block reads, and that no earlier `asc` line of the
    same document made: a reader who copies the lines in order gets `cannot read --public key`. A line
    that ends with `\\` continues on the next line."""
    made: set[str] = set()
    missing = []
    for block in re.findall(r"```[^\n]*\n(.*?)```", text, re.S):
        for line in block.replace("\\\n", " ").splitlines():
            cmd = line.split("#", 1)[0].strip()
            if not cmd.startswith(("asc ", "asclepius ")):
                continue
            missing += [f"{f}: {cmd}" for f in _KEY_IN.findall(cmd) if f not in made]
            made.update(_KEY_OUT.findall(cmd))
    return missing


def test_a_document_makes_each_key_file_before_a_command_reads_it():
    # The Quick start of python/README.md (the PyPI page) ran `asc attest` with no `asc keygen`.
    bad = {str(p.relative_to(ROOT)): m for p in _public_files() if p.suffix == ".md" and p.is_file()
           for m in [_key_files_read_before_made(p.read_text())] if m}
    assert bad == {}


def test_the_key_file_check_finds_a_missing_keygen():
    good = "```\nasc keygen --secret-out k.sec --public-out k.pub\nasc attest . --secret k.sec --public k.pub\n```\n"
    bad = "```\nasc attest . --secret k.sec --public k.pub\nasc verify a.json --key k.pub\n```\n"
    assert _key_files_read_before_made(good) == []
    continued = "```\nasclepius dashboard . \\\n  --secret key.sec --public key.pub   # sign\n```\n"
    assert _key_files_read_before_made(continued) == [
        "key.sec: asclepius dashboard .    --secret key.sec --public key.pub",
        "key.pub: asclepius dashboard .    --secret key.sec --public key.pub"]
    assert _key_files_read_before_made(bad) == ["k.sec: asc attest . --secret k.sec --public k.pub",
                                                "k.pub: asc attest . --secret k.sec --public k.pub",
                                                "k.pub: asc verify a.json --key k.pub"]
