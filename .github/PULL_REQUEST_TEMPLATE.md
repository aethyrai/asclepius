## What this change does

<!-- One or two sentences in plain words. Give one real example. -->

## Why

<!-- The problem. Link the issue: "Closes #123". -->

## Checklist

- [ ] Each commit has a `Signed-off-by` line (`git commit -s`). See the file CONTRIBUTING.md.
- [ ] I wrote the test first, and I saw it fail.
- [ ] `ruff check`, `mypy` and the test suite pass, with 100% coverage.
- [ ] A new rule has positive and negative fixtures.
- [ ] A new output key is in the schema in `ownreports.py`.
- [ ] A new control or date has a record in `docs/standards/`.
- [ ] A claim in a document has a test or a command that proves it.
- [ ] The tool stays read-only and offline, and a failure gives exit 2.
