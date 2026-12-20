---
name: bump-upstream
description: OpenCVE patches in vulnflow.sh and the checklist for bumping OPENCVE_REF, DD_REF, Dependency-Track or Mattermost. Use before editing opencve_* functions or changing an upstream pin.
---

# Bumping upstream stacks

Also re-check the endpoints listed in `vulnflow/bootstrap.py`, `vulnflow/clients.py` and
`docs/development.md` "Verified vs assumed" against a clone of the exact tag.

- `opencve-start` runs upstream `install.sh` subcommands (`init-docker-stack`,
  `clone-repositories`, `import-opencve-kb`, `start-opencve-dag`) instead of `start`, whose
  last step is an interactive `createsuperuser`; it re-implements upstream's
  `verify-container-versions`. When bumping `OPENCVE_REF`, diff the `start)` case in
  upstream `docker/install.sh` and mirror any new steps.
- `opencve-prepare` patches upstream's `scheduler/Dockerfile` to pin `celery`/`kombu`
  (`opencve_pin_celery` in `vulnflow.sh`; Celery 5.7 breaks Airflow 2.10.4, opencve/opencve#810).
  It restores the file before each checkout and skips itself once upstream's
  `requirements.txt` pins celery. Remove it when an `OPENCVE_REF` with the fix is adopted.
- OpenCVE single sign-on (#143): `opencve_sso_env`/`opencve_sso_settings` in `vulnflow.sh`
  add allauth's OpenID Connect provider `tsidp` to the marked `settings.py` block, with the
  adapter `stacks/opencve/vulnflow_sso.py` (mounted by the overlay; sign-up only with a
  `vulnflow-*` claim, organisation role from the claims, no linking by email). The client
  secret goes to OpenCVE's `conf/.env`, never to `settings.py`. Invalid values fail closed
  (no SSO settings). When bumping `OPENCVE_REF`, check the allauth version, the adapter
  hooks it overrides, `Membership` roles, and the callback path (`settings/oidc/<id>/...`).
  allauth builds the callback from the request: `ACCOUNT_DEFAULT_HTTP_PROTOCOL = "https"` in
  the block, and `opencve_nginx_host` patches upstream's nginx template to `Host $http_host`
  (its `$host` drops the port); check both still hold after a bump.
- `opencve-prepare` also patches upstream's `web/Dockerfile` to install `OPENCVE_WEB_PINS`
  after the requirements install (`opencve_pin_web`): newer Django 5.2 LTS, DRF (with
  drf-nested-routers), django-allauth, requests and oauthlib than v3.1.0 pins. A pin is
  dropped once upstream pins that version or newer. Nothing else bumps these (Dependabot
  can't see them): take new releases after the cooldown, and check a bump on the server with
  a test-tagged build (`manage.py check`, `migrate --plan`, `spectacular`, the SSO adapter
  import, the pages and the v2 API with the token). When bumping `OPENCVE_REF`, compare the
  list with upstream's `web/requirements.txt` and remove it when upstream catches up.
- `opencve-prepare` also replaces upstream's shared Airflow Fernet key and webserver
  `secret_key` and binds OpenCVE's ports to 127.0.0.1 (`opencve_harden_airflow`). A key
  change on an existing install needs `opencve_reset_airflow_connections` (SQL delete of the
  two Airflow connections before `init-docker-stack`): `airflow connections delete` can't
  decrypt them. When bumping `OPENCVE_REF`, check the default Fernet key, the `ports:` lines,
  the connection names in `set-airflow-connections`, and that nothing else is encrypted.
- The OpenCVE overlay also replaces upstream's `redis/redis-stack:latest` (not rebuilt since
  2025-11) with an exact `redis:8.x` tag. OpenCVE needs the JSON module, built into Redis 8.
  When bumping `OPENCVE_REF`, check the redis service and any new Redis module commands
  (`json()`, `ft()`, `ts()`) in upstream's code.
- The overlay also pins OpenCVE's postgres (upstream: floating `postgres:${POSTGRES_VERSION:-15}`)
  to an exact `15.x-trixie` tag with a digest, which Dependabot keeps current. When bumping
  `OPENCVE_REF`, check upstream's postgres major: a new one needs a dump and restore by hand
  (`upgrade auto` reports it as manual). Upstream mounts the volume at the misspelled
  `/var/lib/postgreqsql/data` and sets `PGDATA` to the same path, so the data is in the named
  volume `opencve_postgres-db`; keep both if upstream fixes one of them.
- `opencve-prepare` also purges `sudo` and `docker-ce-cli` from the Airflow images
  (`opencve_slim_airflow`, a `RUN` after the last stage's `ENV OPENCVE_VERSION`). When
  bumping `OPENCVE_REF` (or Airflow), check that the DAGs still use no DockerOperator, no
  `run_as_user`/`default_impersonation`, and that the entrypoint calls neither; then a
  test build: the five DAGs load (`DagBag` with `airflow.cfg` mounted), `airflow version`.
