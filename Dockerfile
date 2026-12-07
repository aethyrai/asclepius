# asclepius — minimal, non-root container image.
#
# Build:  docker build -t asclepius:local .
# PQ-readiness scan of a checkout (read-only mount):
#   docker run --rm -v "$PWD:/scan:ro" asclepius:local pq-scan /scan
#
# Optional extras (signature verify / cert parsing) are NOT installed by default,
# keeping the runtime supply chain minimal. Build with --build-arg EXTRAS to add them.
ARG EXTRAS=""

# Base image pinned by digest (multi-arch index of `python:3.12-slim`, resolved 2026-09-27 with
# `docker buildx imagetools inspect python:3.12-slim`). Bump both stages together.
FROM python:3.12-slim@sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f AS build
WORKDIR /src
# python/ holds a symlink that points OUTSIDE it and must resolve at build time, or the wheel
# silently loses its content:
#   python/LICENSE -> ../LICENSE  (license notice in the wheel)
COPY LICENSE /src/LICENSE
COPY python/ /src/python/
RUN pip install --no-cache-dir build \
 && python -m build --wheel --outdir /dist /src/python \
 && python -c 'import glob, sys, zipfile; n = zipfile.ZipFile(glob.glob("/dist/*.whl")[0]).namelist(); \
ok = any(x.endswith(".dist-info/licenses/LICENSE") for x in n); \
sys.exit(0 if ok else "wheel is missing LICENSE (unresolved symlink?)")'

FROM python:3.12-slim@sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f AS runtime
ARG EXTRAS
LABEL org.opencontainers.image.title="asclepius" \
      org.opencontainers.image.description="Offline post-quantum readiness scanner (CBOM + signed attestation)" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/aethyrai/asclepius"
COPY --from=build /dist/*.whl /tmp/
# EXTRAS is an extras suffix like "[verify,certs]" (note: no spaces).
RUN whl=$(ls /tmp/*.whl) && pip install --no-cache-dir "${whl}${EXTRAS}" && rm -rf /tmp/*.whl
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin asclepius
USER asclepius
WORKDIR /scan
ENTRYPOINT ["asc"]
CMD ["--help"]
