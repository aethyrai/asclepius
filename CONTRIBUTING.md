# Contributing

Thank you for your help. This page gives the rules for a change to asclepius.

Related pages: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [GOVERNANCE.md](GOVERNANCE.md),
[MAINTAINERS.md](MAINTAINERS.md), [SUPPORT.md](SUPPORT.md), [SECURITY.md](SECURITY.md),
[RELEASING.md](RELEASING.md), [DCO](DCO).

## Licence and sign-off

Contributions are under the Apache-2.0 licence. There is no contributor licence agreement.

Each commit must have a sign-off line. With the line, you certify the
[Developer Certificate of Origin](DCO), version 1.1: you have the right to submit the change under
the licence of the project.

```
git commit -s -m "fix: read the dh19 group of Libreswan"
```

The option `-s` adds this line with your name and your address:

```
Signed-off-by: Your Name <you@example.org>
```

Use your real name. The sign-off must have the name and the address of the commit author. CI fails
a pull request with a commit that has no such line.

## AI tools

You can use AI tools to write a change. You are the author. You review each line, you test it, and
you answer for it. Your sign-off covers the whole change. The project does not require a note about
AI tools, and it does not forbid one.

## Before you start

- For a wrong or missing finding, open an issue with the form. Give the smallest input that shows it.
- For a larger change, open an issue first and describe the plan. A maintainer answers before you
  write the code.
- For a vulnerability, do not open an issue. Read [SECURITY.md](SECURITY.md).

## Set up

```
cd python
uv sync --all-extras
```

## The gates

Run these from `python/`. CI runs the same commands.

```
uv run --locked --all-extras ruff check .
uv run --locked --all-extras mypy
uv run --isolated --locked --all-extras pytest -q --cov=asclepius --cov-fail-under=100
```

The coverage gate needs the signer program: the tests of the signing commands run it. Build a
development build first (see "The signer program" below). Without the program those tests skip, and
the coverage is below 100%.

Coverage must stay at 100%. If you built the Rust module (`asclepius-core`), also run:

```
uv run --locked --all-extras pytest -q tests/test_native_parity.py -rs
```

The Rust module must give the same findings as the Python path.

The dashboard (`python/src/asclepius/web/`) has JavaScript tests. They need Node 22 or later, and no
npm package. `pytest` runs them through `tests/test_web_js.py`. Without Node that test skips, but CI
sets `ASCLEPIUS_REQUIRE_NODE=1`, so a change to the dashboard must pass them. Run them directly from
the repository root:

```
node --test "python/tests/web/*.test.mjs"
```

Give the pattern in quotes. A directory name in its place fails on Node 22.

## The signer program

The signer (`signer/`) is a small Go program that makes keys, signs and verifies. A scan does not
need it. The signing commands and their tests do. Read [signer/README.md](signer/README.md) first.

You need the Go version in `signer/GO_VERSION`, from <https://go.dev/dl/>. A system package can be
another version, and the build script refuses another version.

```
cd signer
GOTOOLCHAIN=local go vet ./...
GOTOOLCHAIN=local go test ./...
GOTOOLCHAIN=local go test -tags devmodule ./...
cd ..
sh scripts/build-signer.sh python/src/asclepius/_bin
sh scripts/check-signer.sh python/src/asclepius/_bin/asclepius-signer
```

That is the release form of the program: the pinned Go holds the certified source archive, and the
script checks it. `scripts/build-signer.sh --dev` gives a development build. It is for tests only:
its output says `"release": false`, and the tool refuses it unless the variable
`ASCLEPIUS_DEV_SIGNER=1` is set. The test suite sets that variable itself when the program that it
finds is a development build. Do not set it for real work. CI runs the signing tests with each of
the two forms.

## Rules for a change

1. Write the test first. Run it, and see it fail.
2. The tool stays read-only and offline.
3. A failure gives exit 2. It never gives a clean result.
4. A claim in a document needs a test or a command that proves it.
5. A control or a date needs a record of its primary document in `docs/standards/`.
6. Keep one change in one pull request.

## Add a detection rule

A rule is data in `python/src/asclepius/data/packs/pq-readiness.yaml`. Read
[docs/writing-packs.md](docs/writing-packs.md) first.

1. Write the positive fixtures: small files that the rule must match. Put them in
   `python/tests/fixtures/detect/<rule-id>/positive/`.
2. Write the negative fixtures: files that the rule must not match at high confidence. Include a
   sentence of prose that names the algorithm. Put them in `.../negative/`.
3. Add the rule id to `RULES` in `python/tests/test_detect_more.py`. Run the tests. They must fail.
4. Write the rule. Run the tests again. They must pass.
5. Run `asc validate pq-readiness`.

A pattern needs context, such as a call or an assignment. A bare word also matches prose.

## Add an algorithm name for settings files

Names in SSH and TLS settings are in the `config_algorithms` table of the pack. Add the name to the
correct list, and add a test in `python/tests/test_configscan.py`.

## Change an output format

The tool recognises its own report files by an exact schema in
`python/src/asclepius/ownreports.py`. When you add a key or a sentence to an output, add it to the
schema. A test generates each output and fails when one does not match.

## Review and merge

- A maintainer reviews each pull request of a contributor. See [GOVERNANCE.md](GOVERNANCE.md) for
  who decides.
- CI must pass: the gates, the sign-off check and the tests on each Python version.
  A pull request runs the tests on Linux with each Python version, and on macOS with Python 3.12.
  A push to `main` adds Python 3.9 and 3.14 on macOS. The signer program is built and run on Linux
  and on macOS for each pull request. A maintainer can start a manual run of a branch, which runs
  each job.
- A maintainer merges. A contributor does not merge their own pull request.
- While the project has one maintainer, a change by the maintainer merges when all checks pass. A change
  by a contributor is reviewed by the maintainer. When a second maintainer joins, each change needs the
  approval of a maintainer who is not its author.
- A reviewer checks the tests first, then the change, then the documents.

## Commit messages

Use the conventional form: `feat:`, `fix:`, `docs:`, `test:`, `ci:`, `chore:`. Write what changed and
why, in full sentences.

## Licence headers

Source files have no licence header. The `LICENSE` and `NOTICE` files cover the tree, and Apache-2.0
does not require a header in each file.
