# Releases

This page is for maintainers.

## Version numbers

asclepius uses three numbers: `MAJOR.MINOR.PATCH`.

- While the major number is 0, the tool is in beta. A minor release can change an output format or a
  command.
- A patch release has fixes only.
- A change to the attestation format gets a new `schema_version`.
- The signer program has its own version: `ProgramVersion` in `signer/constants.go`, which
  `signer/check_test.go` asserts. It changes only when the signer changes, not with the package. A
  changed signer changes `signer/release-sha256.txt`, and it needs a new reference build on all three
  platforms.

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

1. On each platform of the signer program, on a runner of that platform: it builds the signer two
   times and requires the same file, the file of `signer/release-sha256.txt`, the build line of the
   certified module and the program's own `info` (release form, ready, certificate). Then it builds
   the wheel of that platform and installs it with pip and with uv, and it signs.
2. It runs the test suite with the release program, builds the source archive and the single file
   `asclepius.pyz` with the digests of the three programs, and runs the single file with its signer.
3. The release gate (`scripts/release-gate.py`) checks each file: one wheel for each platform with
   its own program, no wheel for any platform, a source archive with no program, the single file
   with no program inside, and a sample statement of the release form.
4. It writes `SHA256SUMS` and a build-provenance attestation.
5. It makes the GitHub Release: three wheels, the source archive, `asclepius.pyz`, the three signer
   programs (`asclepius-signer-linux-amd64`, `-linux-arm64`, `-darwin-arm64`) and `SHA256SUMS`.
6. It builds the container image for linux/amd64 with the signer program, signs in it, and then
   pushes it. A tag without a suffix also gets the tag `latest`.

## PyPI

Publication to PyPI is a separate, manual step.

1. Open the workflow `release` in the Actions tab.
2. Run it from the version tag.
3. A reviewer of the `pypi` environment approves the run.

The job does not build the files again. It downloads the files of the GitHub Release of the tag,
checks them against `SHA256SUMS` and with the release gate, and publishes the wheels and the source
archive. So PyPI has the files that the checksums and the provenance of the tag run cover. Before the upload
it verifies the provenance attestation of each file with `gh attestation verify`: a file that was
replaced after the tag run has none, and the job stops. The attestations exist only when the
repository is public, so publish to PyPI after the switch to public. The job
stops if the ref is not a version tag, or if the tag is not the version of the package. A
version on PyPI cannot be replaced. PyPI gets the three wheels and the source archive.

## After a release

1. Check a download: `sha256sum -c SHA256SUMS` and `gh attestation verify asclepius.pyz --repo aethyrai/asclepius`.
2. Run `asc --version` from the wheel and from the single file.
3. Run `asc keygen`, `asc attest` and `asc verify` from the wheel. The output names the
   certificate.
