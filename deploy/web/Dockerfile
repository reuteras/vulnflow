# vulnflow's start page with tsidp login and the config view (#140): webapp/vulnflow_web,
# served by gunicorn. Its own image so the vulnflow package and the glue image stay free
# of dependencies; the build exports the pins and hashes from webapp/uv.lock.
# Same base images and layout as deploy/Dockerfile: a uv-managed
# Python and a venv built on Debian, run on Chainguard's glibc-dynamic.
FROM ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af AS uv

FROM docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS build
ENV UV_PYTHON=3.15 \
    UV_PYTHON_INSTALL_DIR=/python \
    UV_PYTHON_PREFERENCE=only-managed \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy
# --require-hashes: only the exact files in the lock; --only-binary: wheels only, so no
# package's build scripts run here
COPY webapp/pyproject.toml webapp/uv.lock /tmp/webapp/
RUN --mount=type=bind,from=uv,source=/uv,target=/bin/uv \
    uv python install \
 && uv venv /venv \
 && uv export --project /tmp/webapp --frozen --no-dev --no-emit-project \
      --format requirements-txt --output-file /tmp/requirements.txt --quiet \
 && uv pip install --python /venv/bin/python --require-hashes --no-deps \
      --only-binary :all: -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt
# Drop the parts of the interpreter the app never uses: the bundled pip, Tcl/Tk, IDLE,
# ensurepip and C headers.
RUN set -eu; \
    py=$(echo /python/cpython-"$UV_PYTHON"-*-gnu); \
    rm -rf "$py"/include "$py"/share "$py"/lib/libtcl* "$py"/lib/tcl* \
        "$py"/lib/tk* "$py"/lib/itcl* "$py"/lib/thread* "$py"/lib/pkgconfig \
        "$py"/lib/python3.*/site-packages "$py"/lib/python3.*/ensurepip \
        "$py"/lib/python3.*/idlelib "$py"/lib/python3.*/tkinter \
        "$py"/lib/python3.*/turtledemo "$py"/lib/python3.*/lib-dynload/_tkinter.*

FROM cgr.dev/chainguard/glibc-dynamic:latest@sha256:4f076ea9e26eb05353ab8aa0af7c43f0f6086152a52dc30b212dbdd7147565c3
# The venv's python is a symlink to the interpreter, so both keep their paths.
COPY --from=build /python /python
COPY --from=build /venv /venv
COPY vulnflow/ /app/vulnflow/
COPY webapp/vulnflow_web/ /app/vulnflow_web/
COPY deploy/web/gunicorn.conf.py /app/gunicorn.conf.py
WORKDIR /app
ENV PATH=/venv/bin:/usr/local/bin:/usr/bin:/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/app
# No passwd entry for 10002 in this image (as with the old useradd, the uid is what matters)
USER 10002:10002
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD ["python", "-c", "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('VULNFLOW_WEB_PORT','8381')+'/healthz')"]
# settings come from the compose file's environment list (never the whole .env); the bind
# address (VULNFLOW_WEB_PORT) is in gunicorn.conf.py, as there is no shell to expand it here
ENTRYPOINT ["gunicorn", "--config", "/app/gunicorn.conf.py", "--workers", "2", "--worker-tmp-dir", "/tmp", "--no-control-socket", "--timeout", "300", "--access-logfile", "-", "vulnflow_web:create_app()"]
