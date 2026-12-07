# Releases

This page is for maintainers.

## Version numbers

asclepius uses three numbers: `MAJOR.MINOR.PATCH`.

- While the major number is 0, the tool is in beta. A minor release can change an output format or a
  command.
- A patch release has fixes only.
- A change to the attestation format gets a new `schema_version`.

## What a release needs

1. All gates pass on the release commit, on each Python version in CI.
2. The version is the same in `python/pyproject.toml`, `pyproject.toml`,
   `python/src/asclepius/__init__.py`, `asclepius-core/Cargo.toml` and `asclepius-core/pyproject.toml`.
3. `CHANGELOG.md` has an entry for the version. Each item has a line in plain words and a technical
   line.
4. The examples in the README, `action.yml` and `.pre-commit-hooks.yaml` name the new version.

## Who tags

A maintainer makes the tag `v<version>` on the default branch (`main`) and pushes it.

## What the tag starts

The workflow `release.yml` runs on the tag:

1. It builds the wheel, the source archive and the single file `asclepius.pyz`.
2. It writes `SHA256SUMS` and a build-provenance attestation.
3. It makes the GitHub Release.
4. It builds the container image and pushes it. A tag without a suffix also gets the tag `latest`.

## PyPI

Publication to PyPI is a separate, manual step.

1. Open the workflow `release` in the Actions tab.
2. Run it from the version tag.
3. A reviewer of the `pypi` environment approves the run.

The job stops if the ref is not a version tag, or if the tag is not the version of the package. A
version on PyPI cannot be replaced.

## After a release

1. Check a download: `sha256sum -c SHA256SUMS` and `gh attestation verify asclepius.pyz --repo aethyrai/asclepius`.
2. Run `asc --version` from the wheel and from the single file.
