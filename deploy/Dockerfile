# The glue image: the vulnflow package (standard library only) and cosign.
#
# Build stage: a uv-managed Python (python-build-standalone) and cosign. The Python version
# comes from uv's download list, so a uv bump (Dependabot) is how Python patch releases and
# the OpenSSL they link arrive; `UV_PYTHON` holds the minor. python-build-standalone targets
# an old glibc and links its own OpenSSL, SQLite, zlib, etc. statically, so it runs on the
# Wolfi runtime below.
FROM ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af AS uv

FROM docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS build
ENV UV_PYTHON=3.15 \
    UV_PYTHON_INSTALL_DIR=/python \
    UV_PYTHON_PREFERENCE=only-managed
# ca-certificates: install-cosign.py downloads over https (build stage only; the runtime
# image has its own CA bundle)
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN --mount=type=bind,from=uv,source=/uv,target=/bin/uv \
    uv python install \
 && uv venv /venv
# Drop the parts of the interpreter vulnflow never uses: the bundled pip, Tcl/Tk, IDLE,
# ensurepip and C headers.
RUN set -eu; \
    py=$(echo /python/cpython-"$UV_PYTHON"-*-gnu); \
    rm -rf "$py"/include "$py"/share "$py"/lib/libtcl* "$py"/lib/tcl* \
        "$py"/lib/tk* "$py"/lib/itcl* "$py"/lib/thread* "$py"/lib/pkgconfig \
        "$py"/lib/python3.*/site-packages "$py"/lib/python3.*/ensurepip \
        "$py"/lib/python3.*/idlelib "$py"/lib/python3.*/tkinter \
        "$py"/lib/python3.*/turtledemo "$py"/lib/python3.*/lib-dynload/_tkinter.*
# cosign: `github-sboms` verifies release signatures with it (`verify` in [github.*]). Pinned
# release binary, checked against the sha256 of the cosign_checksums.txt of that release;
# bump COSIGN_VERSION and both sums together (`vulnflow check-updates` is not aware of it).
# Its known vulnerabilities that no release fixes yet are ignored, with a reason and an end
# date, in .github/osv-scanner/osv-scanner.toml; drop them when a bump brings the fix.
ARG TARGETARCH
ARG COSIGN_VERSION=3.1.6
ARG COSIGN_SHA256_AMD64=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6
ARG COSIGN_SHA256_ARM64=bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334
COPY deploy/install-cosign.py /tmp/install-cosign.py
RUN /venv/bin/python /tmp/install-cosign.py && rm /tmp/install-cosign.py \
 && mkdir -p /app/data

# Runtime: Chainguard's Wolfi-based glibc-dynamic (glibc, libgcc, CA certificates, tzdata;
# no shell, package manager or coreutils), so there are no Debian packages to wait on. Free
# tier images only have `latest`, so the digest is the pin; Dependabot proposes new digests.
FROM cgr.dev/chainguard/glibc-dynamic:latest@sha256:4f076ea9e26eb05353ab8aa0af7c43f0f6086152a52dc30b212dbdd7147565c3
# The venv's python is a symlink to the interpreter, so both keep their paths.
COPY --from=build /python /python
COPY --from=build /venv /venv
COPY --from=build /usr/local/bin/cosign /usr/local/bin/cosign
COPY --from=build --chown=10001:10001 /app/data /app/data
COPY vulnflow/ /app/vulnflow/
WORKDIR /app
# HOME: the image has no passwd entry for 10001 (Python and cosign don't need one); /app as
# with the old useradd --home /app. cosign's cache of the Sigstore trust root (TUF) goes in
# /app/data, since /app is read-only for this user.
ENV PATH=/venv/bin:/usr/local/bin:/usr/bin:/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/app \
    TUF_ROOT=/app/data/.sigstore
USER 10001:10001
# For `serve` (the webhook receiver); the dt2dojo service turns it off in compose.
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD ["python", "-c", "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('VULNFLOW_PORT','8380')+'/healthz')"]
# .env is provided via env_file in compose; there is no .env file inside the image
ENTRYPOINT ["python", "-m", "vulnflow", "--env-file", "/nonexistent"]
