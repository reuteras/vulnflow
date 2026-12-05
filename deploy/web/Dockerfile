# vulnflow's start page with tsidp login and the config view (#140): webapp/vulnflow_web,
# served by gunicorn. Its own image so the vulnflow package and the glue image stay free
# of dependencies; the pins and hashes are in webapp/uv.lock (exported to
# webapp/requirements.txt). Same base image as deploy/Dockerfile.
FROM python:3.15.2-slim-trixie@sha256:65a65fc7b30b06cb6df4930fd4650697cb23f4c2698ab81fc87e4b031bc36928
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
# --require-hashes: only the exact files in the lock; --only-binary: wheels only, so no
# package's build scripts run here
COPY webapp/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes --no-deps --only-binary :all: \
      -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt
# APT_REFRESH: `./vulnflow.sh glue-up` passes the date, so the upgrade below runs again each
# day instead of reusing a cached layer from the first build (every RUN after an ARG sees it,
# and a new value is a cache miss there).
ARG APT_REFRESH=
# apt-get upgrade: Debian security updates the official image does not have yet.
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10002 --home /app web
COPY vulnflow/ /app/vulnflow/
COPY webapp/vulnflow_web/ /app/vulnflow_web/
USER web
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD ["python", "-c", "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('VULNFLOW_WEB_PORT','8381')+'/healthz')"]
# settings come from the compose file's environment list (never the whole .env)
ENTRYPOINT ["sh", "-c", "exec gunicorn --bind 0.0.0.0:${VULNFLOW_WEB_PORT:-8381} --workers 2 --worker-tmp-dir /tmp --no-control-socket --timeout 300 --access-logfile - 'vulnflow_web:create_app()'"]
