FROM python:3.15.2-slim-trixie@sha256:65a65fc7b30b06cb6df4930fd4650697cb23f4c2698ab81fc87e4b031bc36928
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY vulnflow/ /app/vulnflow/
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
RUN python /tmp/install-cosign.py && rm /tmp/install-cosign.py
# APT_REFRESH: `./vulnflow.sh glue-up` passes the date, so the upgrade below runs again each
# day instead of reusing a cached layer from the first build (every RUN after an ARG sees it,
# and a new value is a cache miss there).
ARG APT_REFRESH=
# apt-get upgrade: Debian security updates the official image does not have yet.
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home /app vulnflow \
 && mkdir -p /app/data && chown vulnflow /app/data
USER vulnflow
# cosign's cache of the Sigstore trust root (TUF); /app is read-only for this user
ENV TUF_ROOT=/app/data/.sigstore
# For `serve` (the webhook receiver); the dt2dojo service turns it off in compose.
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD ["python", "-c", "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('VULNFLOW_PORT','8380')+'/healthz')"]
# .env is provided via env_file in compose; there is no .env file inside the image
ENTRYPOINT ["python", "-m", "vulnflow", "--env-file", "/nonexistent"]
