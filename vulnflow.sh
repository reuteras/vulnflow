#!/usr/bin/env bash
# vulnflow orchestrator: OpenCVE + Dependency-Track + DefectDojo + vulnflow glue.
#
# Each upstream project is installed with ITS OWN supported method (OpenCVE install.sh,
# DefectDojo's compose file, Dependency-Track's quickstart compose) instead of a
# hand-merged mega-compose, so upgrades follow upstream docs.
#
# Usage: ./vulnflow.sh <command>
#   setup             everything below in order, unattended (rerunnable; resumes after a failure)
#   init              create .env / add keys new in .env.example / fill in empty secrets (rerunnable)
#   env-sync [--dry-run]  add keys that are new in .env.example to .env (values kept)
#   check             verify docker/compose/git and free ports
#   opencve-prepare   clone OpenCVE, generate its config, replace upstream default passwords
#   opencve-start     build + start OpenCVE, no prompts (upstream: ~30-60 min first time)
#   opencve-rebuild   rebuild OpenCVE's images without the cache (Debian/base image fixes),
#                     back to the old ones if unhealthy; upgrade auto does it every
#                     VULNFLOW_REBUILD_DAYS days
#   opencve-bootstrap admin + org + service user + API token, projects, webhooks (rerunnable)
#   dtrack-up         start Dependency-Track 5.x and bootstrap it (admin pw, team, API key)
#   dt-bootstrap      only the Dependency-Track bootstrap step (rerunnable)
#   dojo-up           clone + start DefectDojo and bootstrap it (admin pw, API key)
#   dd-bootstrap      only the DefectDojo bootstrap step (rerunnable)
#   glue-up           build + start vulnflow receiver and dt2dojo loop
#   chat-up           optional local chat (Mattermost) for the P1/P2 alerts (rerunnable)
#   tailscale         apply VULNFLOW_TS_HOST: tailnet URLs in .env + tailscale serve (or undo)
#   all               dtrack-up, dojo-up, glue-up (no OpenCVE; use setup for everything)
#   up                start everything again after down or a reboot (no rebuild/bootstrap)
#   down              stop everything; volumes (data) are kept
#   destroy [--yes]   delete all containers, data volumes, upstream/ and .env (asks first)
#   status            show containers and health endpoints
#   check-updates     newer upstream releases (7-day cooldown) and pinned versions not deployed
#   upgrade C [V] [--now]  back up C's database, then deploy C (dojo|opencve|dtrack) at the
#                     version pinned in the repo, or at V (--now: V is not the reviewed pin)
#   upgrade auto [--dry-run]  every stack whose pinned images/refs the server does not run
#                     yet: dump, deploy, health check, result mailed (the update script)
#   tui               terminal UI: findings (filter, details, mark), alerts, hosts, updates
#   report K [--always]  K = daily|weekly digest, mailed to VULNFLOW_REPORT_TO with sendmail;
#                     pqc = post-quantum readiness, to VULNFLOW_PQC_REPORT_TO
#   newsletter M      M = weekly|daily|alert <id>: per-team OSINT newsletter ([news.*] in
#                     machines.toml), mailed with sendmail
#   schedule A        A = install|remove|status: systemd timers for the reports, newsletters
#                     and dt-acl (hourly)
#   dt-acl            DT portfolio access control: each agent/CI team writes only its own
#                     projects (container projects: every agent with the containers scan)
#   completion        print bash/zsh tab completion: source <(./vulnflow.sh completion)
#   cli ARGS          the Python CLI (python3 -m vulnflow ARGS) with .env and the host's chat
#                     address, e.g. ./vulnflow.sh cli dt2dojo
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UP="$ROOT/upstream"
OPENCVE_NET=opencve_default # upstream compose project "opencve", default network
CHAT_NET=vulnflow-chat_default # stacks/mattermost (optional local chat)
DTRACK_NET=vulnflow-dtrack_default # stacks/dependency-track (the start page's dry runs)
cd "$ROOT"

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mWARN\033[0m %s\n' "$*" >&2; }
die() {
  printf '\033[1;31mERROR\033[0m %s\n' "$*" >&2
  exit 1
}

load_env() {
  [[ -f .env ]] || die ".env missing - run ./vulnflow.sh init"
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
}

# On the host the local chat is 127.0.0.1:<MM_PORT>, not "mattermost" (its network name, as
# the webhook URLs in .env have it): receiver.reachable_hook rewrites them
vulnflow() {
  VULNFLOW_CHAT_HOOK_BASE="${VULNFLOW_CHAT_HOOK_BASE:-http://127.0.0.1:${MM_PORT:-8065}}" \
    python3 -m vulnflow --env-file .env "$@"
}

# Secrets vulnflow.sh generates when empty: NAME:random-bytes
SECRETS=(DT_DB_PASSWORD:24 DT_ADMIN_PASSWORD:24 DD_ADMIN_PASSWORD:24 DD_SECRET_KEY:32
  DD_CREDENTIAL_AES_256_KEY:16 OPENCVE_ADMIN_PASSWORD:24 VULNFLOW_WEBHOOK_TOKEN:32
  MM_ADMIN_PASSWORD:24 MM_DB_PASSWORD:24)

cmd_init() {
  if [[ -f .env ]]; then
    log ".env exists; adding keys new in .env.example, filling in empty secrets"
    chmod 600 .env
    # new settings arrive with their comments and defaults; existing values stay
    vulnflow env-sync
  else
    cp .env.example .env
  fi
  chmod 600 .env
  load_env
  local s name n out=""
  for s in "${SECRETS[@]}"; do
    name="${s%%:*}" n="${s##*:}"
    if [[ -z "${!name:-}" ]]; then
      out+="$name=$(openssl rand -hex "$n")"$'\n'
      echo "  gen   $name"
    fi
  done
  # via stdin so the values never show up in a process list
  [[ -z "$out" ]] || printf '%s' "$out" | vulnflow env-set
  log ".env ready (mode 600)"
}

# GNU stat (Linux) vs BSD stat (macOS)
if stat -c %u / >/dev/null 2>&1; then
  file_uid() { stat -c %u "$1"; }
  file_mode() { stat -c %a "$1"; }
  fs_type() { stat -f -c %T "$1"; }
else
  file_uid() { stat -f %u "$1"; }
  file_mode() { stat -f %Lp "$1"; }
  fs_type() { mount | awk -v m="$(df "$1" | awk 'NR==2 {print $NF}')" \
    '$3 == m {gsub(/[(,]/, "", $4); print $4}'; }
fi

# A checkout on a VM shared folder (virtiofs/9p/vboxsf/NFS) can map ownership and modes in
# ways that break the stacks: git refuses foreign-owned clones, chmod 600 may not stick, and
# containers bind-mount config files from upstream/ (OpenCVE's web .env, airflow.cfg).
check_filesystem() {
  local fs probe mode uid
  fs="$(fs_type "$ROOT" 2>/dev/null || true)"
  uid="$(file_uid "$ROOT")"
  probe="$(mktemp "$ROOT/.vulnflow-fscheck.XXXXXX")" || die "cannot create files in $ROOT"
  chmod 600 "$probe" 2>/dev/null || true
  mode="$(file_mode "$probe")"
  rm -f "$probe"
  local shared=0
  case "$fs" in
    virtiofs | v9fs | 9p | fuse* | vboxsf | nfs* | smb* | cifs | prl_fs) shared=1 ;;
  esac
  [[ "$uid" == "$(id -u)" ]] || shared=1
  if [[ "$mode" != "600" ]]; then
    warn "chmod 600 doesn't stick on $ROOT (filesystem: ${fs:-?}, got mode $mode):"
    warn "  .env and OpenCVE's config files would be readable by others. Use a local disk."
  fi
  if ((shared)); then
    warn "$ROOT looks like a shared/mounted folder (filesystem: ${fs:-?}, owner uid $uid," \
      "you are $(id -u)). git is handled, but containers bind-mount files from upstream/;"
    warn "  if a container can't read them (permission denied in its logs), run from a clone" \
      "on the VM's local disk instead."
  else
    echo "  filesystem ${fs:-?}: local, owned by you"
  fi
}

port_free() { ! grep -qE "[:.]$1\$" < <( (ss -ltnH 2>/dev/null || netstat -ltn 2>/dev/null) | awk '{print $4}'); }

# Listening TCP sockets that are reachable from outside loopback and the tailnet
# (Tailscale: 100.64.0.0/10 and fd7a:115c:a1e0::/48). Docker-published ports bypass an
# input-chain firewall such as ufw, so a stack that starts publishing on 0.0.0.0 would be
# public even with a "deny incoming" policy. Linux only (ss).
check_exposure() {
  if ! command -v ss >/dev/null; then
    echo "  exposure check skipped (no ss; Linux only)"
    return 0
  fi
  local open
  open="$(ss -ltnH | awk '{a = $4; gsub(/%[^]:]+/, "", a); print a}' | grep -vE \
    '^(127\.[0-9.]+|\[::1\]|\[::ffff:127\.[0-9.]+\]|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9.]+|\[fd7a:115c:a1e0:[0-9a-f:]*\]):[0-9]+$' \
    | sort -u || true)"
  if [[ -z "$open" ]]; then
    echo "  exposure: only loopback and tailnet listeners"
    return 0
  fi
  warn "listening beyond loopback/tailnet (the host firewall must block these;"
  warn "  Docker-published ports bypass ufw):"
  local a
  while read -r a; do warn "    $a"; done <<<"$open"
}

cmd_check() {
  command -v docker >/dev/null || die "docker not found"
  docker compose version >/dev/null 2>&1 || die "docker compose v2 plugin not found"
  command -v git >/dev/null || die "git not found"
  local t
  for t in openssl curl python3; do command -v "$t" >/dev/null || die "$t not found"; done
  python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' \
    || die "python3 >= 3.11 needed on the host (vulnflow uses tomllib)"
  log "docker: $(docker --version)"
  log "compose: $(docker compose version --short)"
  check_filesystem
  load_env
  local p
  for p in 80 8080 "${DT_API_PORT:-8180}" "${DT_UI_PORT:-8181}" "${DD_PORT:-8280}" 8443 \
    "${VULNFLOW_PORT:-8380}" "${VULNFLOW_WEB_PORT:-8381}"; do
    if port_free "$p"; then echo "  port $p free"; else warn "port $p already in use"; fi
  done
  check_exposure
  if [[ -n "${VULNFLOW_TS_HOST:-}" ]]; then
    command -v tailscale >/dev/null || die "VULNFLOW_TS_HOST is set but tailscale is not installed"
    ts_resolve || die "VULNFLOW_TS_HOST=${VULNFLOW_TS_HOST}: cannot resolve the tailnet name"
    echo "  tailnet name $TS_HOST"
  fi
  local mem
  mem="$(awk '/MemTotal/ {printf "%d", $2/1024/1024}' /proc/meminfo 2>/dev/null || echo 0)"
  ((mem >= 12)) || warn "~${mem} GB RAM; all three stacks together want ~12 GB+"
  local swap
  swap="$(awk '/SwapTotal/ {printf "%d", $2/1024/1024}' /proc/meminfo 2>/dev/null || echo 0)"
  if ((mem < 16 && swap < 4)); then
    warn "~${mem} GB RAM and ${swap} GB swap: add 4-8 GB swap so the first imports don't get" \
      "OOM-killed (docs/sboms.md 'Own machines (push agents)')"
  fi
}

clone_or_update() { # url dir ref
  local url="$1" dir="$2" ref="${3:-}"
  # safe.directory for just these calls: on a shared/mounted folder the clone can be owned
  # by another uid, and git refuses it ("dubious ownership"). No global git config change.
  local g=(git -c "safe.directory=$dir" -C "$dir")
  if [[ ! -d "$dir/.git" ]]; then
    git clone --quiet "$url" "$dir"
  fi
  if [[ -n "$ref" ]]; then
    # Not `fetch --tags`: upstream moves floating tags (DefectDojo's nightly-dev), and git
    # refuses to clobber them, which failed every rerun. Fetch the branches plus only the
    # pinned tag; no `+`, so a moved release tag still fails loudly.
    "${g[@]}" fetch --quiet --no-tags origin '+refs/heads/*:refs/remotes/origin/*' \
      || die "git fetch failed in $dir"
    if "${g[@]}" ls-remote --exit-code --tags origin "refs/tags/$ref" >/dev/null; then
      "${g[@]}" fetch --quiet --no-tags origin "refs/tags/$ref:refs/tags/$ref" \
        || die "tag $ref in $url points elsewhere than the local one: upstream moved a release tag? Check before deleting it in $dir"
    fi
    "${g[@]}" checkout --quiet "$ref"
  fi
  log "$(basename "$dir") at $("${g[@]}" describe --tags --always 2>/dev/null)"
}

# Set KEY=value in a dotenv-style file (replace or append). Values must be sed-safe
# (we only pass hex secrets and CIDR lists).
set_kv() { # file key value
  local f="$1" k="$2" v="$3"
  if grep -qE "^#? *$k=" "$f"; then
    sed -i.bak -E "s|^#? *$k=.*|$k=$v|" "$f" && rm -f "$f.bak"
  else
    printf '%s=%s\n' "$k" "$v" >>"$f"
  fi
}

opencve_args() { if [[ -n "${OPENCVE_REF:-}" ]]; then echo "-r $OPENCVE_REF"; fi; }
opencve_compose() { (cd "$UP/opencve/docker" && docker compose "$@"); }

# Upstream's nginx resolves `webserver` once at start (proxy_pass http://webserver:8000, no
# resolver), so after a compose up that recreated the webserver (new address) it answers 502
# until it restarts. Take the webserver's container id before the up, call this after.
opencve_webserver_id() { opencve_compose ps -q webserver 2>/dev/null || true; }
# Upstream's nginx template forwards `Host $host`, which drops the port, so behind tailscale
# serve Django saw vulnflow.<tailnet>.ts.net instead of ...:8480 and allauth's OIDC callback
# URL didn't match the one registered at tsidp ("redirect_uri mismatch", 2026-11-30).
# `$http_host` is the browser's Host header as tailscale serve passes it on, port included.
# The template is rendered only when nginx starts: OPENCVE_NGINX_CHANGED restarts it.
OPENCVE_NGINX_CHANGED=0
opencve_nginx_host() {
  local t="$UP/opencve/docker/conf/opencve.conf.template"
  [[ -f "$t" ]] || return 0
  # shellcheck disable=SC2016 # nginx variables, meant literally
  grep -qE '^[[:space:]]*proxy_set_header[[:space:]]+Host \$host;' "$t" || return 0
  # shellcheck disable=SC2016
  sed -i.bak -E 's/^([[:space:]]*proxy_set_header[[:space:]]+Host )\$host;/\1$http_host;/' "$t" \
    && rm -f "$t.bak"
  OPENCVE_NGINX_CHANGED=1
  log "OpenCVE: nginx forwards the Host header with its port (\$http_host)"
}

opencve_fix_nginx() { # webserver container id from before the compose up
  [[ -n "$(opencve_compose ps -q nginx 2>/dev/null)" ]] || return 0
  [[ "$(opencve_webserver_id)" != "$1" ]] || return 0
  log "OpenCVE: webserver recreated; restarting nginx (it keeps the old address)"
  opencve_compose restart nginx
}

# restart: unless-stopped for OpenCVE's long-running services (upstream: on-failure, so a
# reboot left them down), and the rest of stacks/opencve/docker-compose.override.yaml.
# docker compose loads the file from that directory by itself. Copied by every command that
# starts OpenCVE (opencve-prepare, opencve-start, up), so an edit applies on the next one.
opencve_overlay() {
  [[ -d "$UP/opencve/docker" ]] || return 0
  cp "$ROOT/stacks/opencve/docker-compose.override.yaml" "$UP/opencve/docker/"
}

# OpenCVE v3.1.0 pins apache-airflow-providers-celery but not celery, so a fresh build gets
# celery 5.7.0 (2026-11-05), which removed celery.backends.database.retry; the Airflow worker
# and scheduler then crash on import (opencve/opencve#810). Pin the versions from Airflow
# 2.10.4's constraints, as upstream PR #817 does. The scheduler image takes requirements.txt
# from a git clone made during the build, so patch the local Dockerfile's pip install line.
# Skipped once upstream's requirements.txt pins celery itself.
OPENCVE_CELERY_PINS="celery==5.4.0 kombu==5.4.2"
opencve_pin_celery() {
  local df="$UP/opencve/scheduler/Dockerfile" req="$UP/opencve/scheduler/requirements.txt"
  if grep -qiE '^celery==' "$req"; then
    log "OpenCVE: upstream pins celery; no build patch needed (drop opencve_pin_celery)"
    return
  fi
  grep -qF "/requirements.txt $OPENCVE_CELERY_PINS" "$df" && return
  grep -q 'pip install --no-cache-dir -r /requirements.txt$' "$df" \
    || die "OpenCVE scheduler/Dockerfile changed; update opencve_pin_celery in vulnflow.sh"
  sed -i.bak "s#pip install --no-cache-dir -r /requirements.txt\$#& $OPENCVE_CELERY_PINS#" "$df"
  rm -f "$df.bak"
  log "OpenCVE: pinned $OPENCVE_CELERY_PINS in the scheduler image (opencve/opencve#810)"
}

# The Airflow base image (apache/airflow:slim-2.10.4) ships sudo and the Docker CLI
# (docker-ce-cli, for the DockerOperator). OpenCVE uses neither: no DockerOperator in its
# DAGs and no docker socket, no task impersonation (default_impersonation is empty, no
# run_as_user), no sudoers rules for the airflow user, and the entrypoint calls neither;
# install.sh runs its docker commands on the host. They only brought findings (sudo 3, the
# CLI's Go stdlib 6, in each of the three images), so purge them in the image's last stage,
# while it is still root. dpkg, not apt: the package lists are gone by then, and dpkg skips
# a package that isn't installed. SUDO_FORCE_REMOVE: sudo's prerm refuses otherwise, so that
# nobody locks themselves out of a host whose root has no password; in this image root is
# only the build, and airflow had no sudo rights anyway. Checked against v3.1.0 on
# 2026-12-20 (no installed package depends on either).
OPENCVE_AIRFLOW_PURGE="sudo docker-ce-cli"
opencve_slim_airflow() {
  # shellcheck disable=SC2016 # a Dockerfile line, meant literally
  local df="$UP/opencve/scheduler/Dockerfile" anchor='ENV OPENCVE_VERSION=${OPENCVE_VERSION}'
  grep -qF "dpkg --purge $OPENCVE_AIRFLOW_PURGE" "$df" && return
  [[ "$(grep -cxF "$anchor" "$df")" == 1 ]] \
    || die "OpenCVE scheduler/Dockerfile changed; update opencve_slim_airflow in vulnflow.sh"
  awk -v a="$anchor" -v add="RUN SUDO_FORCE_REMOVE=yes dpkg --purge $OPENCVE_AIRFLOW_PURGE" \
    '{ print } $0 == a { print add }' "$df" >"$df.new" && mv "$df.new" "$df"
  log "OpenCVE: Airflow images without $OPENCVE_AIRFLOW_PURGE"
}

# OpenCVE v3.1.0's web/requirements.txt pins releases with known vulnerabilities, fixed in
# later releases: django 5.2.11 (40 findings, 1 critical), djangorestframework 3.15.2 (5),
# requests 2.32.3 (2), django-allauth 65.13.0 (1), and oauthlib, which that set resolves to
# 3.3.1 (4; not in requirements.txt). drf-nested-routers moves with DRF (0.96.0 needs
# DRF >= 3.17.2). Nothing upgrades these by itself: they come with OPENCVE_REF, which
# Dependabot can't see, and a rebuild reinstalls the same pins. The webserver image takes
# requirements.txt from a git clone made during the build, and pip refuses a second,
# conflicting == pin, so patch the local Dockerfile to install these in a second pip install
# after upstream's. A pin is dropped once upstream pins that version or newer. Checked
# against v3.1.0 on 2026-12-20: manage.py check, migrate --plan (no migrations), spectacular,
# the SSO adapter, and the same answers as the old image for the pages and the v2 API.
# Bump a pin after the cooldown; remove the list when OPENCVE_REF catches up.
OPENCVE_WEB_PINS=(
  django==5.2.20
  djangorestframework==3.18.3
  drf-nested-routers==0.96.0
  "django-allauth[socialaccount,openid,mfa]==65.23.2"
  requests==2.34.2
  oauthlib==4.0.1
)
opencve_pin_web() {
  local df="$UP/opencve/web/Dockerfile" req="$UP/opencve/web/requirements.txt"
  local line='python3 -m pip install -r opencve/web/requirements.txt' p name ver up install=""
  for p in "${OPENCVE_WEB_PINS[@]}"; do
    name="${p%%[[=]*}" ver="${p##*==}"
    up="$(grep -iE "^$name(\[[^]]*\])?==[0-9.]+[[:space:]]*\$" "$req" | sed -E 's/.*==([0-9.]+).*/\1/' || true)"
    if [[ -n "$up" && "$(printf '%s\n' "$up" "$ver" | sort -V | tail -n 1)" == "$up" ]]; then
      log "OpenCVE: upstream pins $name $up; drop $p from OPENCVE_WEB_PINS"
      continue
    fi
    install+=" '$p'"
  done
  # the original line first: a pin list from an earlier run is replaced, not added to
  sed -i.bak -E "s#^(RUN $line) && python3 -m pip install .*\$#\\1#" "$df"
  rm -f "$df.bak"
  grep -q "^RUN $line\$" "$df" \
    || die "OpenCVE web/Dockerfile changed; update opencve_pin_web in vulnflow.sh"
  [[ -n "$install" ]] || return 0
  sed -i.bak "s#^RUN $line\$#& \\&\\& python3 -m pip install$install#" "$df"
  rm -f "$df.bak"
  log "OpenCVE: webserver image installs$install after upstream's requirements"
}

# Upstream defaults that are the same in every OpenCVE install. Values in docker/.env win
# over airflow.cfg (AIRFLOW__SECTION__KEY). On an existing install a new Fernet key makes
# the stored Airflow connections undecryptable; opencve_reset_airflow_connections (run by
# opencve-start) deletes them so install.sh recreates them. A new webserver key only ends
# UI sessions.
OPENCVE_DEFAULT_FERNET="ywvTuNQw6bW-UlEyS0ykTqiz9on1cyMlHT7e1Ddo060="
opencve_harden_airflow() { # docker/.env
  local denv="$1" v
  v="$(sed -n "s/^AIRFLOW__CORE__FERNET_KEY=//p" "$denv" | tr -d "'\"")"
  if [[ -z "$v" || "$v" == "$OPENCVE_DEFAULT_FERNET" ]]; then
    # Fernet key: 32 random bytes, url-safe base64
    set_kv "$denv" AIRFLOW__CORE__FERNET_KEY "$(openssl rand -base64 32 | tr '+/' '-_')"
    log "OpenCVE: random Airflow Fernet key"
  fi
  if ! grep -qE '^AIRFLOW__WEBSERVER__SECRET_KEY=.+' "$denv"; then
    set_kv "$denv" AIRFLOW__WEBSERVER__SECRET_KEY "$(openssl rand -hex 32)"
    log "OpenCVE: random Airflow webserver secret_key (airflow.cfg ships a fixed one)"
  fi
  # Upstream publishes nginx (80) and the Airflow UI (8080) on all interfaces. The values
  # only feed compose's "${PORT}:80" (and a log line in install.sh), so an IP prefix works.
  local k
  for k in OPENCVE_PORT AIRFLOW_WEBSERVER_PORT; do
    v="$(sed -n "s/^$k=//p" "$denv")"
    if [[ -n "$v" && "$v" != *:* ]]; then
      set_kv "$denv" "$k" "127.0.0.1:$v"
      log "OpenCVE: $k bound to 127.0.0.1:$v"
    fi
  done
}

cmd_opencve_prepare() {
  load_env
  mkdir -p "$UP"
  # Undo our build patch first so a ref change doesn't trip over a modified file
  [[ -d "$UP/opencve/.git" ]] \
    && git -c "safe.directory=$UP/opencve" -C "$UP/opencve" checkout --quiet -- scheduler/Dockerfile web/Dockerfile
  clone_or_update https://github.com/opencve/opencve.git "$UP/opencve" "${OPENCVE_REF:-}"
  opencve_slim_airflow
  opencve_pin_celery
  opencve_pin_web
  # shellcheck disable=SC2046
  (cd "$UP/opencve/docker" && ./install.sh $(opencve_args) prepare)

  # Upstream ships postgres opencve/opencve and Airflow airflow/airflow. Postgres only
  # reads its password when the volume is first created, so never rotate after that.
  local denv="$UP/opencve/docker/.env" wenv="$UP/opencve/web/opencve/conf/.env" pg
  pg="$(sed -n 's/^POSTGRES_PASSWORD=//p' "$denv")"
  if [[ "$pg" == "opencve" ]]; then
    if [[ -n "$(opencve_compose ps -a -q postgres 2>/dev/null)" ]]; then
      warn "OpenCVE postgres already initialized with the default password; not rotating"
    else
      pg="$(openssl rand -hex 24)"
      set_kv "$denv" POSTGRES_PASSWORD "$pg"
      log "OpenCVE: random postgres password"
    fi
  fi
  # Keep Django's DB URLs in sync with POSTGRES_PASSWORD
  sed -i.bak -E "s#^(OPENCVE_(DATABASE_URL|V1_DATABASE)=postgresql://[^:]+:)[^@]*@#\1$pg@#" "$wenv"
  rm -f "$wenv.bak"
  if grep -q '^_AIRFLOW_WWW_USER_PASSWORD=airflow$' "$denv"; then
    set_kv "$denv" _AIRFLOW_WWW_USER_PASSWORD "$(openssl rand -hex 16)"
    log "OpenCVE: random Airflow UI password (in $denv)"
  fi
  opencve_harden_airflow "$denv"
  opencve_overlay
  chmod 600 "$denv" "$wenv"
  if [[ -n "${VULNFLOW_TS_HOST:-}" ]]; then
    ts_resolve || die "cannot resolve VULNFLOW_TS_HOST=$VULNFLOW_TS_HOST (is tailscale up?)"
  fi
  opencve_set_origins "$TS_HOST"
  cat <<EOF

Next:
  1. ./vulnflow.sh opencve-start      (first build + CVE import take a long time)
  2. ./vulnflow.sh opencve-bootstrap  (admin, org '${OPENCVE_ORG}', API token, projects, webhooks)
EOF
}

# install.sh init-docker-stack recreates the Airflow connections opencve_postgres and
# opencve_redis on every run, but deletes them with "airflow connections delete", which
# has to decrypt them first and fails (silently) after a Fernet key change; the following
# "connections add" then crashes with InvalidToken. Delete the rows in SQL instead, which
# needs no key. OpenCVE v3.1.0 stores nothing else Fernet-encrypted (no Airflow Variables).
opencve_reset_airflow_connections() {
  [[ -n "$(opencve_compose ps -q --status running postgres 2>/dev/null)" ]] || return 0
  local user
  user="$(sed -n 's/^POSTGRES_USER=//p' "$UP/opencve/docker/.env")"
  opencve_compose exec -T postgres psql -q -U "${user:-opencve}" -d opencve -v ON_ERROR_STOP=1 \
    -c "DO \$\$ BEGIN IF to_regclass('public.connection') IS NOT NULL THEN
          DELETE FROM connection WHERE conn_id IN ('opencve_postgres', 'opencve_redis');
        END IF; END \$\$;" >/dev/null \
    || die "could not reset OpenCVE's Airflow connections"
}

cmd_opencve_start() {
  load_env
  [[ -d "$UP/opencve/docker" ]] || die "run ./vulnflow.sh opencve-prepare first"
  # Upstream's "install.sh start" is these steps followed by an interactive
  # create-superuser prompt. Run the steps (each is an install.sh subcommand) and let
  # opencve-bootstrap create the admin from .env instead, so nothing waits for a human.
  opencve_reset_airflow_connections
  # init-docker-stack runs `docker compose up -d`: copy the overlay first, so a changed
  # stacks/opencve/docker-compose.override.yaml applies here as in opencve-prepare and up
  opencve_overlay
  local step web0
  web0="$(opencve_webserver_id)"
  for step in init-docker-stack clone-repositories import-opencve-kb start-opencve-dag; do
    # shellcheck disable=SC2046
    (cd "$UP/opencve/docker" && ./install.sh $(opencve_args) "$step") \
      || die "OpenCVE install.sh $step failed"
  done
  recreate_stale opencve_compose
  opencve_fix_nginx "$web0"
  # Same check as upstream's verify-container-versions (only built into "start")
  local want web sched
  want="$(sed -n 's/^OPENCVE_VERSION=//p' "$UP/opencve/docker/.env")"
  web="$(opencve_compose exec -T webserver printenv OPENCVE_VERSION 2>/dev/null || true)"
  sched="$(opencve_compose exec -T airflow-scheduler printenv OPENCVE_VERSION 2>/dev/null || true)"
  [[ "$web" == "$want" && "$sched" == "$want" ]] \
    || die "OpenCVE container versions (web '$web', scheduler '$sched') != OPENCVE_VERSION '$want'"
  log "OpenCVE $want web: http://localhost  Airflow: http://localhost:8080"
  log "Next: ./vulnflow.sh opencve-bootstrap"
}

wait_http() { # url seconds
  local i
  for ((i = 0; i < $2; i += 5)); do
    case "$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$1" || true)" in
      2* | 3*) return 0 ;;
    esac
    sleep 5
  done
  die "$1 did not come up within $2 s"
}

cmd_opencve_bootstrap() {
  load_env
  [[ -d "$UP/opencve/docker" ]] || die "run ./vulnflow.sh opencve-prepare + opencve-start first"
  [[ -n "$(opencve_compose ps -q webserver 2>/dev/null)" ]] \
    || die "OpenCVE webserver not running - ./vulnflow.sh opencve-start"

  wait_http "$(opencve_local_url)/" 300

  # 1. Admin, org, service user, read-write org token (no API for these: Django shell).
  #    Inputs go in on stdin as a JSON header, never on a command line.
  [[ -n "${OPENCVE_ADMIN_PASSWORD:-}" ]] || die "OPENCVE_ADMIN_PASSWORD empty - run ./vulnflow.sh init"
  local out tok
  out="$({
    python3 -I -c 'import json, os
e = os.environ
print("VF = " + json.dumps({
    "org": e["OPENCVE_ORG"], "user": "vulnflow", "token": e.get("OPENCVE_TOKEN", ""),
    "admin": {"username": e.get("OPENCVE_ADMIN_USER") or "admin",
              "email": e.get("OPENCVE_ADMIN_EMAIL") or "admin@localhost.invalid",
              "password": e["OPENCVE_ADMIN_PASSWORD"]}}))'
    cat "$ROOT/stacks/opencve/bootstrap_org.py"
  } | opencve_compose exec -T webserver python manage.py shell)" \
    || die "OpenCVE admin/org/token bootstrap failed"
  if grep -q '^ADMIN_CREATED=1' <<<"$out"; then
    log "OpenCVE: admin '${OPENCVE_ADMIN_USER:-admin}' created (password: OPENCVE_ADMIN_PASSWORD in .env)"
  fi
  tok="$(sed -n 's/^OPENCVE_TOKEN=//p' <<<"$out" | head -n1)"
  if [[ -n "$tok" ]]; then
    printf 'OPENCVE_TOKEN=%s\n' "$tok" | vulnflow env-set
    log "OpenCVE: new org token written to .env as OPENCVE_TOKEN"
    load_env
  elif grep -q '^OPENCVE_TOKEN_OK=1' <<<"$out"; then
    log "OpenCVE: existing OPENCVE_TOKEN still valid"
  else
    die "unexpected output from OpenCVE bootstrap: $out"
  fi

  # 2. Receiver, attached to OpenCVE's network as "vulnflow-receiver" so Airflow can reach it
  cmd_glue_up
  # 3. Projects + subscriptions from inventory.toml (API)
  vulnflow opencve-bootstrap || die "OpenCVE project sync failed"
  # 4. Per project a webhook notification + an alert automation that sends it. Django
  #    shell, not the API: v3.1.0's API refuses every private webhook URL (no allow-list).
  #    The input line carries the webhook token, so it only goes through the pipe.
  out="$({
    vulnflow opencve-webhook-input
    cat "$ROOT/stacks/opencve/bootstrap_webhooks.py"
  } | opencve_compose exec -T webserver python manage.py shell)" \
    || die "OpenCVE webhook bootstrap failed"
  grep -q '^WEBHOOK ' <<<"$out" || die "unexpected output from OpenCVE webhook bootstrap: $out"
  sed -n 's/^WEBHOOK \(.*\)/  ok    OpenCVE webhook + automation: \1/p' <<<"$out"
  if grep -q '^MISSING ' <<<"$out"; then
    die "OpenCVE projects missing: $(sed -n 's/^MISSING //p' <<<"$out" | tr '\n' ' ')"
  fi
}

cmd_dtrack_up() {
  load_env
  docker compose --env-file .env -f stacks/dependency-track/docker-compose.yml up -d
  log "Bootstrapping Dependency-Track (waits for the API server; first start takes a while)"
  vulnflow dt-bootstrap || die "bootstrap failed; rerun ./vulnflow.sh dt-bootstrap once DT is healthy"
  log "Dependency-Track UI: http://localhost:${DT_UI_PORT:-8181}  user admin, password"
  log "  DT_ADMIN_PASSWORD in .env; team 'vulnflow' key is in .env as DT_API_KEY"
}

dojo_compose() {
  # Upstream's compose reads these from the environment; without them it falls back to
  # hard-coded keys and ":latest" images.
  [[ -n "${DD_SECRET_KEY:-}" && -n "${DD_CREDENTIAL_AES_256_KEY:-}" ]] \
    || die "DD_SECRET_KEY/DD_CREDENTIAL_AES_256_KEY empty - run ./vulnflow.sh init"
  local ver="${DD_REF:-master}"
  [[ "$ver" == "master" ]] && ver=latest && warn "DD_REF=master: using :latest images"
  (cd "$UP/defectdojo" && DD_PORT="${DD_PORT:-8280}" DJANGO_VERSION="$ver" NGINX_VERSION="$ver" \
    docker compose -f docker-compose.yml -f "$ROOT/stacks/defectdojo/override.yml" "$@")
}

cmd_dojo_up() {
  load_env
  mkdir -p "$UP"
  clone_or_update https://github.com/DefectDojo/django-DefectDojo.git "$UP/defectdojo" \
    "${DD_REF:-master}"
  dojo_compose up -d
  log "Bootstrapping DefectDojo (waits for the initializer; can take several minutes)"
  vulnflow dd-bootstrap || die "bootstrap failed; rerun ./vulnflow.sh dd-bootstrap"
  log "DefectDojo: http://localhost:${DD_PORT:-8280}  user ${DD_ADMIN_USER:-admin}, password"
  log "  DD_ADMIN_PASSWORD in .env; API key in .env as DD_API_KEY"
}

glue_compose() {
  # each container's own slice of .env (vulnflow/envscope.py); env_file must exist for
  # every compose command, and an edited .env reaches the containers on the next up
  vulnflow glue-env >/dev/null
  # the ignore ledger dt2dojo appends to (#181): the operator's file, group-writable, and
  # the operator's uid/gid (the start page runs as them, dt2dojo gets the group)
  [[ -d data/ignored.jsonl ]] &&
    die "data/ignored.jsonl is a directory (left by an old bind mount?); remove it if empty"
  [[ -e data/ignored.jsonl ]] || : >data/ignored.jsonl
  chmod g+w data/ignored.jsonl
  # the start page's triage queue (#198): the page appends, dt2dojo applies; same setup
  [[ -d data/triage-requests.jsonl ]] &&
    die "data/triage-requests.jsonl is a directory (left by an old bind mount?); remove it if empty"
  [[ -e data/triage-requests.jsonl ]] || : >data/triage-requests.jsonl
  chmod 660 data/triage-requests.jsonl
  # the fixes view (#216): dt2dojo rewrites it in place every round, the page reads it
  [[ -d data/fixes.json ]] &&
    die "data/fixes.json is a directory (left by an old bind mount?); remove it if empty"
  [[ -e data/fixes.json ]] || : >data/fixes.json
  chmod 660 data/fixes.json
  # the post-quantum view (#226): dt2dojo rewrites it in place every few hours
  [[ -d data/pqc.json ]] &&
    die "data/pqc.json is a directory (left by an old bind mount?); remove it if empty"
  [[ -e data/pqc.json ]] || : >data/pqc.json
  chmod 660 data/pqc.json
  # findings dt2dojo held back (#225): rewritten in place every round, read by the host's
  # report, priorities and TUI
  [[ -d data/held-back.json ]] &&
    die "data/held-back.json is a directory (left by an old bind mount?); remove it if empty"
  [[ -e data/held-back.json ]] || : >data/held-back.json
  chmod 660 data/held-back.json
  # the NVD indexes `disputed` caches on the host: dt2dojo only reads them
  mkdir -p data/nvd && chmod 755 data/nvd
  VULNFLOW_UID="$(id -u)" VULNFLOW_GID="$(id -g)"
  export VULNFLOW_UID VULNFLOW_GID
  local files=(-f deploy/docker-compose.glue.yml)
  if docker network inspect "$OPENCVE_NET" >/dev/null 2>&1; then
    files+=(-f deploy/docker-compose.glue-opencve.yml)
  fi
  if docker network inspect "$CHAT_NET" >/dev/null 2>&1; then
    files+=(-f deploy/docker-compose.glue-chat.yml)
  fi
  if docker network inspect "$DTRACK_NET" >/dev/null 2>&1; then
    files+=(-f deploy/docker-compose.glue-dtrack.yml)
  fi
  # machines.toml ([github.*], [subscriptions.*], [chat.*]) into dt2dojo and the receiver,
  # read-only, only if it exists
  local machines="${VULNFLOW_MACHINES:-machines.toml}"
  if [[ -f "$machines" ]]; then
    VULNFLOW_MACHINES_HOST="$(cd "$(dirname "$machines")" && pwd)/$(basename "$machines")"
    # the start page edits it as this user and keeps earlier versions here (#140)
    mkdir -p data/config-history && chmod 700 data/config-history
    export VULNFLOW_MACHINES_HOST
    files+=(-f deploy/docker-compose.glue-machines.yml)
  fi
  # the device list (device-sboms, net:<name> projects) into dt2dojo, read-only, if it exists
  local devices="${VULNFLOW_DEVICES:-devices.csv}"
  if [[ -f "$devices" ]]; then
    VULNFLOW_DEVICES_HOST="$(cd "$(dirname "$devices")" && pwd)/$(basename "$devices")"
    VULNFLOW_DEVICES_FILE="/app/devices.${devices##*.}"
    export VULNFLOW_DEVICES_HOST VULNFLOW_DEVICES_FILE
    files+=(-f deploy/docker-compose.glue-devices.yml)
  fi
  docker compose --env-file .env "${files[@]}" "$@"
}

# Recreate the containers of a compose project that still run an older build of their
# image. With Docker's containerd image store, `up -d` can leave a container on its old
# image when only the image behind the tag changed (the glue `web` on 2026-12-05, OpenCVE
# before), and the nightly `docker system prune` then deletes that nameless image under
# the running container (the agent can't scan it, a restart has nothing to start). Only
# images this project built (their com.docker.compose.project label): a pulled image whose
# tag moved is left alone, so nothing gets upgraded here by surprise.
recreate_stale() { # compose-function (glue_compose, opencve_compose)
  local fn="$1" c project svc ref run want built stale=()
  for c in $("$fn" ps -q 2>/dev/null); do
    IFS=$'\t' read -r project svc ref run < <(docker inspect -f \
      '{{index .Config.Labels "com.docker.compose.project"}}{{"\t"}}{{index .Config.Labels "com.docker.compose.service"}}{{"\t"}}{{.Config.Image}}{{"\t"}}{{.Image}}' \
      "$c" 2>/dev/null) || continue
    want="$(docker image inspect -f '{{.Id}}' "$ref" 2>/dev/null)" || continue
    built="$(docker image inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$ref" 2>/dev/null)" || continue
    if [[ -n "$want" && "$want" != "$run" && "$built" == "$project" ]]; then stale+=("$svc"); fi
  done
  ((${#stale[@]})) || return 0
  log "Recreating on their rebuilt images: ${stale[*]}"
  "$fn" up -d --no-deps --force-recreate "${stale[@]}"
}

cmd_glue_up() {
  load_env
  [[ -n "${VULNFLOW_WEBHOOK_TOKEN:-}" ]] || die "VULNFLOW_WEBHOOK_TOKEN empty"
  # The glue images run on a digest-pinned Chainguard base with no package manager, so a
  # rebuild only picks up repository changes; base updates arrive as Dependabot digest PRs.
  glue_compose build
  glue_compose up -d
  recreate_stale glue_compose
  log "Receiver: http://127.0.0.1:${VULNFLOW_PORT:-8380}/opencve"
  log "Start page: http://127.0.0.1:${VULNFLOW_WEB_PORT:-8381}/"
  if docker network inspect "$OPENCVE_NET" >/dev/null 2>&1; then
    log "  and http://vulnflow-receiver:${VULNFLOW_PORT:-8380}/opencve on $OPENCVE_NET"
  fi
}

# ---- Optional local chat (stacks/mattermost) ------------------------------------
# Mattermost Team Edition, so the P1/P2 alerts can be seen without an outside chat
# service. chat-up starts it, has `vulnflow mm-bootstrap` create the admin, team
# `vulnflow`, channels `alerts` and `soc` with incoming webhooks (VULNFLOW_CHAT_WEBHOOK and
# VULNFLOW_SOC_WEBHOOK in .env), plus a channel per [chat.*] of machines.toml
# (VULNFLOW_CHAT_WEBHOOK_<NAME>),
# and recreates the receiver on the chat network. Not part of setup; rerunnable.
chat_compose() { docker compose --env-file .env -f stacks/mattermost/docker-compose.yml "$@"; }
chat_installed() { docker volume inspect vulnflow-chat_mattermost-data >/dev/null 2>&1; }
chat_url() {
  if [[ -n "$TS_HOST" ]]; then echo "https://$TS_HOST:${MM_PORT:-8065}"; else echo "http://localhost:${MM_PORT:-8065}"; fi
}

cmd_chat_up() {
  cmd_init # MM_* secrets on an install from before the chat
  load_env
  ts_prepare || warn "cannot resolve VULNFLOW_TS_HOST=$VULNFLOW_TS_HOST; chat stays on localhost"
  load_env
  log "Mattermost (local chat)"
  chat_compose up -d
  vulnflow mm-bootstrap
  load_env # VULNFLOW_CHAT_WEBHOOK, VULNFLOW_SOC_WEBHOOK
  # The receiver joins the chat network; both read the webhooks mm-bootstrap just wrote
  # (dt2dojo: kev-watch's KEV channels and finding-watch's [chat.*] channels)
  log "Receiver on the chat network, dt2dojo with the new webhooks"
  glue_compose up -d --force-recreate receiver dt2dojo
  if [[ -n "$TS_HOST" ]]; then ts_serve on; fi
  log "Chat: $(chat_url)  ${MM_ADMIN_USER:-admin} / MM_ADMIN_PASSWORD, team vulnflow, channels alerts, soc, kev-cisa (+ kev-vulncheck) and [chat.*]"
}

# ---- Tailscale -------------------------------------------------------------------
# With VULNFLOW_TS_HOST set, every service stays bound to 127.0.0.1 and `tailscale serve`
# proxies the browser-facing ones on the tailnet only, over HTTPS (MagicDNS certificate):
#   https://<host>:OPENCVE_TS_PORT OpenCVE -> 127.0.0.1:80 (default 8480)
#   https://<host>:DT_UI_PORT  Dependency-Track  -> 127.0.0.1:DT_UI_PORT
#   https://<host>:DT_API_PORT DT API (the DT UI calls it from the browser; also SBOM uploads)
#   https://<host>:DD_PORT     DefectDojo        -> 127.0.0.1:DD_PORT
#   https://<host>             start page (links to the above) -> 127.0.0.1:VULNFLOW_WEB_PORT
#                              (the glue service `web`, `vulnflow web`)
# Not served: Airflow (8080) and the webhook receiver (OpenCVE reaches it on its docker
# network). tailscale serve listens on the Tailscale addresses only and keeps its config
# across reboots. Needs root or `tailscale set --operator=<user>`, and HTTPS certificates
# enabled for the tailnet.
# VULNFLOW_TS_MODE=services (#142) gives OpenCVE, the DT UI, the DT API (for browsers),
# DefectDojo and Mattermost each a Tailscale Service name instead of a port
# (https://vulnflow-opencve.<tailnet>.ts.net, ...; `tailscale serve --service=svc:<name>`).
# The node keeps https://<host> (start page) and https://<host>:DT_API_PORT (agents and CI
# upload there, so their grants and keys don't change). The node must be allowed to
# advertise the services: a tag in the tailnet policy's autoApprovers for each svc name.
TS_HOST=""            # resolved tailnet name, set by ts_resolve
OPENCVE_LOCAL_PORT=80 # opencve_harden_airflow binds OpenCVE's nginx to 127.0.0.1:80

# VULNFLOW_TS_HOST: a name ("vulnflow.tail1234.ts.net"), or "auto" for this node's MagicDNS name
ts_resolve() {
  local h="${VULNFLOW_TS_HOST:-}"
  [[ -n "$h" ]] || return 1
  if [[ "$h" == auto ]]; then
    command -v tailscale >/dev/null || return 1
    h="$(tailscale status --json 2>/dev/null | python3 -I -c \
      'import json, sys; print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))' 2>/dev/null)" \
      || return 1
  fi
  [[ "$h" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || return 1
  TS_HOST="$h"
}

ts_mode() { # ports (default) or services
  local m="${VULNFLOW_TS_MODE:-ports}"
  [[ "$m" == ports || "$m" == services ]] || die "VULNFLOW_TS_MODE must be ports or services, got '$m'"
  echo "$m"
}

# Tailscale Service name of a vulnflow service (services mode): VULNFLOW_TS_SVC_<KEY>, else
# vulnflow-<key>. Keys: opencve dtrack dtrack-api defectdojo chat.
ts_svc_name() {
  local key="$1" var name
  var="VULNFLOW_TS_SVC_$(printf '%s' "$key" | tr 'a-z-' 'A-Z_')"
  name="${!var:-vulnflow-$key}"
  [[ "$name" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || die "$var: not a service name: '$name'"
  echo "$name"
}

# The browser-facing URL of a service for the tailnet name in $2, in the current mode
ts_service_url() {
  local key="$1" host="$2" port
  if [[ "$(ts_mode)" == services ]]; then
    echo "https://$(ts_svc_name "$key").${host#*.}"
    return
  fi
  case "$key" in
    opencve) port="${OPENCVE_TS_PORT:-8480}" ;;
    dtrack) port="${DT_UI_PORT:-8181}" ;;
    dtrack-api) port="${DT_API_PORT:-8180}" ;;
    defectdojo) port="${DD_PORT:-8280}" ;;
    chat) port="${MM_PORT:-8065}" ;;
  esac
  echo "https://$host:$port"
}

ts_ports() { # tailnet-port:local-port on the node itself, for mode $1 (default: the current)
  local mode="${1:-$(ts_mode)}"
  if [[ "$mode" == services ]]; then # start page, and the DT API for agents and CI
    printf '%s\n' "443:${VULNFLOW_WEB_PORT:-8381}" "${DT_API_PORT:-8180}:${DT_API_PORT:-8180}"
    return
  fi
  # The start page takes 443 unless OPENCVE_TS_PORT was set to it
  if [[ "${OPENCVE_TS_PORT:-8480}" != 443 ]]; then echo "443:${VULNFLOW_WEB_PORT:-8381}"; fi
  printf '%s\n' "${OPENCVE_TS_PORT:-8480}:$OPENCVE_LOCAL_PORT" \
    "${DT_UI_PORT:-8181}:${DT_UI_PORT:-8181}" "${DT_API_PORT:-8180}:${DT_API_PORT:-8180}" "${DD_PORT:-8280}:${DD_PORT:-8280}"
  if chat_installed; then echo "${MM_PORT:-8065}:${MM_PORT:-8065}"; fi
}

ts_services() { # svc-name:local-port in services mode
  printf '%s\n' "$(ts_svc_name opencve):$OPENCVE_LOCAL_PORT" \
    "$(ts_svc_name dtrack):${DT_UI_PORT:-8181}" "$(ts_svc_name dtrack-api):${DT_API_PORT:-8180}" \
    "$(ts_svc_name defectdojo):${DD_PORT:-8280}"
  if chat_installed; then echo "$(ts_svc_name chat):${MM_PORT:-8065}"; fi
}

# Stop serving a Tailscale Service from this node and drop its handlers (tailscale 1.104
# `serve drain` / `serve clear <service>`); no error when it was never set up.
ts_service_remove() {
  tailscale serve drain "svc:$1" >/dev/null 2>&1 || true
  tailscale serve clear "svc:$1" >/dev/null 2>&1 || true
}

ts_serve_fail() {
  die "tailscale serve failed: run as root or 'sudo tailscale set --operator=$USER'," \
    "enable HTTPS certificates for the tailnet (admin console, DNS), and in services mode" \
    "let this node advertise the svc names (tailnet policy: a tag in autoApprovers)"
}

# on: the current mode's entries, after removing the other mode's (nothing lingers after a
# switch); off: every entry of both modes.
ts_serve() { # on|off
  local pub loc svc mode other
  mode="$(ts_mode)"
  other=ports
  [[ "$mode" == ports ]] && other=services
  if [[ "$1" == off ]]; then
    while IFS=: read -r pub loc; do
      tailscale serve --https="$pub" off >/dev/null 2>&1 || true
    done < <(ts_ports ports; ts_ports services)
    while IFS=: read -r svc loc; do
      ts_service_remove "$svc"
    done < <(ts_services)
    return 0
  fi
  if [[ "$other" == services ]]; then
    while IFS=: read -r svc loc; do
      ts_service_remove "$svc"
    done < <(ts_services)
  else
    while IFS=: read -r pub loc; do
      if ! grep -q "^$pub:" <<<"$(ts_ports services)"; then
        tailscale serve --https="$pub" off >/dev/null 2>&1 || true
      fi
    done < <(ts_ports ports)
  fi
  while IFS=: read -r pub loc; do
    tailscale serve --bg --https="$pub" "http://127.0.0.1:$loc" >/dev/null || ts_serve_fail
  done < <(ts_ports)
  if [[ "$mode" == services ]]; then
    while IFS=: read -r svc loc; do
      tailscale serve --bg --service="svc:$svc" --https=443 "http://127.0.0.1:$loc" >/dev/null \
        || ts_serve_fail
    done < <(ts_services)
  fi
}

# Browser-facing URLs in .env: for the tailnet name in $1, or back to localhost when empty.
# DT_PUBLIC_API_URL is baked into the DT frontend container; DD_SITE_URL and
# DD_CSRF_TRUSTED_ORIGINS go to DefectDojo's uwsgi (stacks/defectdojo/override.yml);
# OPENCVE_URL is used in chat links, so commands on this host use OPENCVE_API_URL.
ts_env_values() {
  local dd="http://localhost:${DD_PORT:-8280}"
  if [[ -n "$1" ]]; then
    local ddu
    ddu="$(ts_service_url defectdojo "$1")"
    printf '%s\n' "DT_PUBLIC_API_URL=$(ts_service_url dtrack-api "$1")" \
      "DD_SITE_URL=$ddu" \
      "DD_CSRF_TRUSTED_ORIGINS=$ddu,$dd" \
      "OPENCVE_URL=$(ts_service_url opencve "$1")" \
      "OPENCVE_API_URL=${OPENCVE_API_URL:-http://localhost}" \
      "MM_SITE_URL=$(ts_service_url chat "$1")" \
      "VULNFLOW_WEB_URL=https://$1"
    if [[ "$(ts_mode)" == services ]]; then
      # links to the DT UI (reports, chat) can't be derived from the API URL any more
      echo "DT_PUBLIC_UI_URL=$(ts_service_url dtrack "$1")"
      # agents and CI keep uploading to the node's port (their grant and keys stay)
      if [[ -z "${VULNFLOW_AGENT_DT_URL:-}" ]]; then
        echo "VULNFLOW_AGENT_DT_URL=https://$1:${DT_API_PORT:-8180}"
      fi
    else
      echo "DT_PUBLIC_UI_URL="
    fi
  else
    printf '%s\n' "DT_PUBLIC_API_URL=http://localhost:${DT_API_PORT:-8180}" "DD_SITE_URL=$dd" \
      "DD_CSRF_TRUSTED_ORIGINS=$dd" "OPENCVE_URL=http://localhost" \
      "MM_SITE_URL=http://localhost:${MM_PORT:-8065}" \
      "VULNFLOW_WEB_URL=http://localhost:${VULNFLOW_WEB_PORT:-8381}"
  fi
}

# OpenCVE's local settings.py (from install.sh prepare, bind-mounted into the webserver)
# gets a marked block:
#  - its own cookie names. Cookies don't separate by port, and OpenCVE (https://<host>:8480)
#    and DefectDojo (https://<host>:8280) are both Django apps with the default `sessionid`
#    and `csrftoken`: logging into one logged you out of the other. DefectDojo has no setting
#    for the names, so OpenCVE's change (one new login there, once).
#  - with tailscale serve, the HTTPS origin: Django compares the browser's Origin with the
#    plain-HTTP request nginx forwards.
#  - WEB_BASE_URL, the base of the links in OpenCVE's own notifications (default
#    https://app.opencve.io). Airflow builds the same links from [opencve] web_base_url
#    (airflow.cfg ships a placeholder), set through AIRFLOW__OPENCVE__WEB_BASE_URL in
#    docker/.env, which every Airflow service loads (`up -d` recreates them on a change).
# Written in place, not with sed -i: a file bind mount keeps pointing at the old inode.
OPENCVE_SETTINGS_CHANGED=0
# Single sign-on through tsidp (#143), once VULNFLOW_OIDC_ISSUER and OPENCVE_OIDC_SECRET are
# set (`python3 -m vulnflow oidc-clients`): allauth's OpenID Connect provider `tsidp` with
# vulnflow's adapter (stacks/opencve/vulnflow_sso.py); local sign-up closed; the local admin
# stays as break-glass. The client secret goes to OpenCVE's conf/.env (mode 600, read by
# base.py), never to the world-readable settings.py. base.py sets env.prefix = "OPENCVE_"
# (v3.1.0, line 14), so the key there is OPENCVE_OIDC_CLIENT_SECRET and settings.py reads
# env.str("OIDC_CLIENT_SECRET") with a default: a missing secret must break only the
# Tailscale button, not OpenCVE (an exception in settings.py stops the webserver).
# opencve_sso_env checks the values and writes the secret (run directly: it sets
# OPENCVE_SETTINGS_CHANGED); opencve_sso_settings prints the settings lines.
OPENCVE_SSO=0
opencve_sso_env() {
  local issuer="${VULNFLOW_OIDC_ISSUER:-}" secret="${OPENCVE_OIDC_SECRET:-}" org="${OPENCVE_ORG:-}"
  local cenv="$UP/opencve/web/opencve/conf/.env"
  OPENCVE_SSO=0
  [[ -n "$issuer" && -n "$secret" ]] || return 0
  if [[ ! "$issuer" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?/?$ || ! "$secret" =~ ^[0-9a-f]{32,}$ \
    || ! "$org" =~ ^[A-Za-z0-9._-]+$ || ! -f "$cenv" ]]; then
    warn "OpenCVE single sign-on not set: VULNFLOW_OIDC_ISSUER must be https://<host>," \
      "OPENCVE_OIDC_SECRET hex (vulnflow oidc-clients), OPENCVE_ORG a plain name"
    return 0
  fi
  if grep -q '^VULNFLOW_OIDC_CLIENT_SECRET=' "$cenv"; then # wrong name before the prefix fix
    sed -i.bak '/^VULNFLOW_OIDC_CLIENT_SECRET=/d' "$cenv" && rm -f "$cenv.bak"
    OPENCVE_SETTINGS_CHANGED=1
  fi
  if ! grep -qxF "OPENCVE_OIDC_CLIENT_SECRET=$secret" "$cenv"; then
    set_kv "$cenv" OPENCVE_OIDC_CLIENT_SECRET "$secret"
    OPENCVE_SETTINGS_CHANGED=1
  fi
  chmod 600 "$cenv"
  OPENCVE_SSO=1
}

opencve_sso_settings() {
  local issuer="${VULNFLOW_OIDC_ISSUER:-}" org="${OPENCVE_ORG:-}" url="${1:-}"
  ((OPENCVE_SSO)) || return 0
  # allauth builds the callback URL with this scheme (base.py says http; Django itself sees
  # plain HTTP behind tailscale serve and nginx)
  if [[ "$url" == https://* ]]; then printf '\n%s' 'ACCOUNT_DEFAULT_HTTP_PROTOCOL = "https"'; fi
  printf '\n%s' \
    "# single sign-on through tsidp (#143); stacks/opencve/vulnflow_sso.py" \
    "INSTALLED_APPS = [*INSTALLED_APPS, \"allauth.socialaccount.providers.openid_connect\"]" \
    "SOCIALACCOUNT_PROVIDERS = {\"openid_connect\": {\"OAUTH_PKCE_ENABLED\": True, \"APPS\": [{" \
    "    \"provider_id\": \"tsidp\", \"name\": \"Tailscale\", \"client_id\": \"opencve\"," \
    "    \"secret\": env.str(\"OIDC_CLIENT_SECRET\", default=\"\")," \
    "    \"settings\": {\"server_url\": \"${issuer%/}\", \"token_auth_method\": \"client_secret_basic\"}}]}}" \
    "SOCIALACCOUNT_ADAPTER = \"opencve.conf.vulnflow_sso.SocialAccountAdapter\"" \
    "SOCIALACCOUNT_AUTO_SIGNUP = True" \
    "SOCIALACCOUNT_EMAIL_AUTHENTICATION = False" \
    "SOCIALACCOUNT_EMAIL_AUTHENTICATION_AUTO_CONNECT = False" \
    "SOCIALACCOUNT_EMAIL_VERIFICATION = \"none\"" \
    "ENABLE_REGISTER = False" \
    "VULNFLOW_OPENCVE_ORG = \"$org\""
}

opencve_set_origins() { # tailnet name, or empty for no trusted origin
  local f="$UP/opencve/web/opencve/conf/settings.py" denv="$UP/opencve/docker/.env" before new
  local url="${OPENCVE_URL:-http://localhost}"
  if [[ -n "$1" ]]; then url="$(ts_service_url opencve "$1")"; fi
  url="${url%/}"
  if [[ ! "$url" =~ ^https?://[A-Za-z0-9.:-]+(/[A-Za-z0-9._~/-]*)?$ ]]; then
    warn "OPENCVE_URL=$url is not a plain http(s) URL; OpenCVE's WEB_BASE_URL not set"
    url=""
  fi
  if [[ -n "$url" && -f "$denv" ]] \
    && ! grep -qxF "AIRFLOW__OPENCVE__WEB_BASE_URL=$url" "$denv"; then
    set_kv "$denv" AIRFLOW__OPENCVE__WEB_BASE_URL "$url"
    log "OpenCVE: Airflow web_base_url $url"
  fi
  [[ -f "$f" ]] || return 0
  before="$(cat "$f")"
  new="$(sed '/^# BEGIN vulnflow/,/^# END vulnflow/d' "$f")"
  new+=$'\n'"# BEGIN vulnflow (vulnflow.sh): own cookie names (DefectDojo uses the defaults on the"
  new+=$'\n'"# same host), the base URL of notification links, and with tailscale serve the"
  new+=$'\n'"# HTTPS origin"
  new+=$'\n'"SESSION_COOKIE_NAME = \"opencve_sessionid\""
  new+=$'\n'"CSRF_COOKIE_NAME = \"opencve_csrftoken\""
  if [[ -n "$url" ]]; then new+=$'\n'"WEB_BASE_URL = \"$url\""; fi
  if [[ -n "$1" ]]; then
    new+=$'\n'"CSRF_TRUSTED_ORIGINS = [\"$url\"]"
  fi
  opencve_nginx_host
  opencve_sso_env
  new+="$(opencve_sso_settings "$url")"
  new+=$'\n'"# END vulnflow"
  [[ "$new" == "$before" ]] && return 0
  printf '%s\n' "$new" >"$f"
  OPENCVE_SETTINGS_CHANGED=1
  if [[ -n "$1" ]]; then
    log "OpenCVE: settings.py: own cookie names, WEB_BASE_URL $url," \
      "trusts origin $url"
  else
    log "OpenCVE: settings.py: own cookie names, WEB_BASE_URL ${url:-unset}, no tailnet origin"
  fi
}

# Resolve the tailnet name and write the URLs that depend on it (no-op when unset).
# Returns 1 when VULNFLOW_TS_HOST is set but can't be resolved.
ts_prepare() {
  if [[ -z "${VULNFLOW_TS_HOST:-}" ]]; then
    opencve_set_origins "" # the cookie names apply without tailscale too
    return 0
  fi
  ts_resolve || return 1
  ts_env_values "$TS_HOST" | vulnflow env-set
  load_env
  opencve_set_origins "$TS_HOST"
}

installed() { [[ -d "$UP/defectdojo" && -f "$UP/opencve/docker/.env" && -n "${DT_API_KEY:-}" ]]; }

opencve_local_url() { echo "${OPENCVE_API_URL:-${OPENCVE_URL:-http://localhost}}"; }

print_logins() {
  local dt="http://localhost:${DT_UI_PORT:-8181}" dd="http://localhost:${DD_PORT:-8280}"
  local oc="http://localhost"
  if [[ -n "$TS_HOST" ]]; then
    dt="$(ts_service_url dtrack "$TS_HOST")" dd="$(ts_service_url defectdojo "$TS_HOST")"
    oc="$(ts_service_url opencve "$TS_HOST")"
  fi
  if [[ -n "$TS_HOST" ]]; then
    log "Start page: https://$TS_HOST (links to everything below)"
  else
    log "Start page: http://localhost:${VULNFLOW_WEB_PORT:-8381}"
  fi
  log "Logins (passwords in .env):"
  log "  Dependency-Track $dt  admin / DT_ADMIN_PASSWORD"
  log "  DefectDojo       $dd  ${DD_ADMIN_USER:-admin} / DD_ADMIN_PASSWORD"
  log "  OpenCVE          $oc  ${OPENCVE_ADMIN_USER:-admin} / OPENCVE_ADMIN_PASSWORD"
  if chat_installed; then
    log "  Mattermost       $(chat_url)  ${MM_ADMIN_USER:-admin} / MM_ADMIN_PASSWORD"
  fi
}

cmd_tailscale() {
  load_env
  if [[ -n "${VULNFLOW_TS_HOST:-}" ]]; then
    command -v tailscale >/dev/null || die "tailscale not installed"
    ts_prepare || die "cannot resolve VULNFLOW_TS_HOST=$VULNFLOW_TS_HOST" \
      "(is tailscale up, with MagicDNS on?)"
    log "Tailnet name $TS_HOST; URLs in .env updated"
  else
    log "VULNFLOW_TS_HOST empty: removing tailscale serve entries, URLs back to localhost"
    if command -v tailscale >/dev/null; then ts_serve off; fi
    ts_env_values "" | vulnflow env-set
    load_env
    opencve_set_origins ""
  fi
  if installed; then
    cmd_up # recreates the containers whose settings changed, then serves when enabled
  else
    log "Stacks not installed yet; ./vulnflow.sh setup uses these URLs"
  fi
}

cmd_status() {
  load_env
  log "vulnflow $(python3 -c 'import vulnflow; print(vulnflow.__version__)')" \
    "($(git describe --tags --always --dirty 2>/dev/null || echo 'no git checkout'))"
  docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}' \
    | grep -Ei 'NAMES|opencve|airflow|dtrack|defectdojo|django|nginx|vulnflow|postgres|redis|mattermost' || true
  local u urls=("http://localhost:${DT_API_PORT:-8180}/health"
    "http://localhost:${DD_PORT:-8280}/login"
    "http://localhost:${VULNFLOW_PORT:-8380}/healthz"
    "http://localhost:${VULNFLOW_WEB_PORT:-8381}/healthz"
    "$(opencve_local_url)/")
  if chat_installed; then urls+=("http://localhost:${MM_PORT:-8065}/api/v4/system/ping"); fi
  for u in "${urls[@]}"; do
    printf '  %-45s %s\n' "$u" "$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$u" || echo down)"
  done
  check_exposure
  # Timers installed before the rename still run poc.sh (the shim); reinstall points them here
  if grep -qs '/poc\.sh ' /etc/systemd/system/vulnflow-report@.service \
    /etc/systemd/system/vulnflow-newsletter@.service; then
    warn "the installed report timers still call poc.sh: rerun ./vulnflow.sh schedule install"
  fi
  if [[ -n "${VULNFLOW_TS_HOST:-}" ]] && command -v tailscale >/dev/null; then
    log "tailscale serve:"
    tailscale serve status || true
  fi
  if [[ -f "${VULNFLOW_MACHINES:-machines.toml}" ]]; then
    log "Own machines (last SBOM push):"
    vulnflow machines || true
  fi
}

cmd_down() {
  load_env
  # Glue first: the receiver is attached to OpenCVE's network, which can't be removed
  # while a container still uses it.
  glue_compose down || true
  if chat_installed; then chat_compose down || true; fi
  if [[ -f "$UP/opencve/docker/.env" ]]; then opencve_compose down || true; fi
  docker compose --env-file .env -f stacks/dependency-track/docker-compose.yml down || true
  if [[ -d "$UP/defectdojo" ]]; then dojo_compose down || true; fi
  log "Stopped (volumes kept; ./vulnflow.sh up starts everything again)"
}

# Start an installed stack again (after down or a reboot): existing images, volumes and
# .env, no clone/build/bootstrap. Use setup for a first install or after changing versions.
cmd_up() {
  load_env
  installed || die "not installed yet - run ./vulnflow.sh setup"
  if ! ts_prepare; then
    warn "cannot resolve VULNFLOW_TS_HOST=$VULNFLOW_TS_HOST (is tailscale up?);"
    warn "  starting with the URLs already in .env and without tailscale serve"
  fi
  log "Dependency-Track"
  docker compose --env-file .env -f stacks/dependency-track/docker-compose.yml up -d
  log "DefectDojo"
  dojo_compose up -d
  log "OpenCVE"
  opencve_overlay
  local web0
  web0="$(opencve_webserver_id)"
  opencve_compose up -d
  recreate_stale opencve_compose
  # settings.py is a bind mount: a running webserver only sees a change after a restart
  if ((OPENCVE_SETTINGS_CHANGED)); then opencve_compose restart webserver; fi
  opencve_fix_nginx "$web0"
  if ((OPENCVE_NGINX_CHANGED)); then opencve_compose restart nginx; fi
  if chat_installed; then
    log "Mattermost"
    chat_compose up -d
  fi
  log "vulnflow glue"
  cmd_glue_up
  log "Waiting for the services to answer"
  wait_http "http://localhost:${DT_API_PORT:-8180}/health" 600
  wait_http "http://localhost:${DD_PORT:-8280}/login" 600
  wait_http "$(opencve_local_url)/" 300
  wait_http "http://localhost:${VULNFLOW_PORT:-8380}/healthz" 120
  wait_http "http://localhost:${VULNFLOW_WEB_PORT:-8381}/healthz" 120
  if [[ -n "$TS_HOST" ]]; then
    log "tailscale serve on $TS_HOST"
    ts_serve on
  fi
  cmd_status
  print_logins
}

# Compose projects of the stacks (DefectDojo's compose has no name:, so it's the
# directory name of the clone). Glue first: it is attached to OpenCVE's and the chat's
# networks.
COMPOSE_PROJECTS=(vulnflow-glue vulnflow-chat opencve vulnflow-dtrack defectdojo)

# Remove everything setup created, for a clean reinstall. Works from Docker labels, so it
# also cleans up when .env or the clones are already gone. Keeps the Docker images.
cmd_destroy() {
  cat <<EOF
This permanently deletes:
  - all containers, networks and Docker volumes (= all data: findings, CVE database,
    projects, users) of compose projects: ${COMPOSE_PROJECTS[*]}
  - $UP (OpenCVE and DefectDojo clones, including their generated config/secrets)
  - $ROOT/data
  - $ROOT/.env (all passwords and API keys)
Kept: Docker images (so the next setup is faster) and this repository.
EOF
  if [[ "${1:-}" != "--yes" ]]; then
    [[ -t 0 ]] || die "no terminal to confirm on; run ./vulnflow.sh destroy --yes"
    local answer
    read -r -p "Type 'destroy' to continue: " answer || answer=""
    [[ "$answer" == "destroy" ]] || die "aborted, nothing deleted"
  fi
  local p ids
  for p in "${COMPOSE_PROJECTS[@]}"; do
    ids="$(docker ps -aq --filter "label=com.docker.compose.project=$p")"
    # shellcheck disable=SC2086
    [[ -z "$ids" ]] || docker rm -f $ids >/dev/null
  done
  for p in "${COMPOSE_PROJECTS[@]}"; do
    ids="$(docker network ls -q --filter "label=com.docker.compose.project=$p")"
    # shellcheck disable=SC2086
    [[ -z "$ids" ]] || docker network rm $ids >/dev/null
    ids="$(docker volume ls -q --filter "label=com.docker.compose.project=$p")"
    # shellcheck disable=SC2086
    [[ -z "$ids" ]] || docker volume rm $ids >/dev/null
    log "removed compose project $p"
  done
  rm -rf -- "$UP" "$ROOT/data" "$ROOT/.env"
  log "Done. ./vulnflow.sh setup installs from scratch."
}

dt_compose() { docker compose --env-file .env -f stacks/dependency-track/docker-compose.yml "$@"; }

# Dump all databases of a stack's "postgres" service (all three upstreams name it so and set
# POSTGRES_USER, a superuser, in the container) to data/backups/<name>-<UTC>.sql.gz. Keeps the
# newest BACKUP_KEEP dumps per stack. Restore into a fresh volume with
#   gunzip -c <file> | <compose> exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d postgres'
BACKUP_KEEP=5
backup_pg() { # name compose-function
  local name="$1" compose="$2" dir="$ROOT/data/backups" f
  [[ -n "$("$compose" ps -q --status running postgres 2>/dev/null)" ]] \
    || die "$name: postgres is not running (./vulnflow.sh up first); nothing changed"
  mkdir -p "$dir"
  chmod 700 "$dir"
  f="$dir/$name-$(date -u +%Y%m%dT%H%M%SZ).sql.gz"
  log "$name: database dump to $f"
  # shellcheck disable=SC2016 # expanded inside the container
  if ! "$compose" exec -T postgres sh -c 'pg_dumpall -U "$POSTGRES_USER"' | gzip >"$f" \
    || [[ "$(gzip -dc "$f" | head -c 1 | wc -c)" -eq 0 ]]; then
    rm -f "$f"
    die "$name: database dump failed; nothing changed"
  fi
  chmod 600 "$f"
  # The glob sorts by the UTC timestamp in the name: oldest first
  local dumps=("$dir/$name-"*.sql.gz)
  if ((${#dumps[@]} > BACKUP_KEEP)); then
    rm -f -- "${dumps[@]:0:${#dumps[@]}-BACKUP_KEEP}"
  fi
}

# Portfolio access control (vulnflow/bootstrap.py dt_acl_sync): with the admin login, which
# only the host has; a container's key must never be able to map (it could mint keys too).
cmd_dt_acl() {
  load_env
  vulnflow dt-acl
}

cmd_check_updates() {
  load_env
  vulnflow check-updates
}

# The receiver's alert log and kev-watch's log live in the glue volume: copy one to a temp
# file and print its name. A stopped receiver leaves no file (report and tui show that as
# an error); nothing logged yet is an empty file. The glue image has no shell or cat
# (Chainguard glibc-dynamic), so its python copies the file.
FETCH_DATA_PY='import pathlib, sys
p = pathlib.Path("/app/data") / sys.argv[1]
sys.stdout.buffer.write(p.read_bytes() if p.is_file() else b"")'
fetch_data_file() {
  local f name="$1"
  f="$(mktemp)"
  if ! glue_compose exec -T receiver python -c "$FETCH_DATA_PY" "$name" \
    >"$f" 2>/dev/null; then
    rm -f "$f"
  fi
  echo "$f"
}
fetch_alerts() { fetch_data_file alerts.jsonl; }

# Terminal UI (vulnflow/tui.py) with the receiver's alert log.
cmd_tui() {
  local alerts rc=0
  load_env
  alerts="$(fetch_alerts)"
  vulnflow tui --alerts "$alerts" || rc=$?
  rm -f "$alerts"
  return "$rc"
}

# sendmail is in /usr/sbin on Debian, which a user's PATH (ssh, cron) leaves out.
find_sendmail() { PATH="$PATH:/usr/sbin:/sbin" command -v sendmail || true; }

# Digest from `vulnflow report` (vulnflow/report.py), mailed with the host's own sendmail
# (postfix, msmtp-mta, nullmailer...). daily: only when something needs action (--always:
# anyway, e.g. to test the mail); weekly: always. pqc (#226): the post-quantum readiness in
# full, always, to VULNFLOW_PQC_REPORT_TO (whoever owns the migration), else
# VULNFLOW_REPORT_TO. No recipient: printed instead (the journal, under the timer).
cmd_report() {
  local kind="${1:-}" alerts="" kevlog="" out rc=0 quiet="" sendmail to mail=() inputs=()
  [[ "$kind" == daily || "$kind" == weekly || "$kind" == pqc ]] ||
    die "usage: ./vulnflow.sh report daily|weekly|pqc [--always]"
  load_env
  [[ "$kind" == daily && "${2:-}" != --always ]] && quiet=1
  to="${VULNFLOW_REPORT_TO:-}"
  [[ "$kind" == pqc && -n "${VULNFLOW_PQC_REPORT_TO:-}" ]] && to="$VULNFLOW_PQC_REPORT_TO"
  sendmail="$(find_sendmail)"
  if [[ -n "$to" && -z "$sendmail" ]]; then
    die "no sendmail: install a mail transfer agent (postfix, msmtp-mta, nullmailer) or empty the recipient in .env"
  fi
  # A whole message (Markdown text part + HTML part) when mailing, Markdown when printing.
  [[ -n "$to" ]] && mail=(--mime --to "$to")
  if [[ "$kind" != pqc ]]; then # the PQC report reads Dependency-Track only
    alerts="$(fetch_alerts)"
    kevlog="$(fetch_data_file kev-new.jsonl)"
    inputs=(--alerts "$alerts" --kev-log "$kevlog")
  fi
  out="$(vulnflow report "$kind" ${inputs[@]+"${inputs[@]}"} ${quiet:+--quiet} ${mail[@]+"${mail[@]}"})" || rc=$?
  [[ -n "$alerts" ]] && rm -f "$alerts" "$kevlog"
  [[ -n "$out" ]] || return "$rc"
  if [[ -z "$to" ]]; then
    printf '%s\n' "$out"
    return "$rc"
  fi
  printf '%s\n' "$out" | "$sendmail" -t -oi
  log "$kind report mailed to $to"
  return "$rc"
}

# systemd timers for the reports (deploy/timers/; @ROOT@ and @USER@ filled in on install).
# The service runs as the user calling this, who needs docker access like for ./vulnflow.sh.
REPORT_UNITS=(vulnflow-report@.service vulnflow-report-daily.timer vulnflow-report-weekly.timer
  vulnflow-report-pqc.timer vulnflow-newsletter@.service vulnflow-newsletter-daily.timer vulnflow-newsletter-weekly.timer
  vulnflow-dt-acl.service vulnflow-dt-acl.timer)
REPORT_TIMERS=(vulnflow-report-daily.timer vulnflow-report-weekly.timer
  vulnflow-newsletter-daily.timer vulnflow-newsletter-weekly.timer vulnflow-dt-acl.timer)
cmd_schedule() {
  local u
  command -v systemctl >/dev/null || die "systemctl not found: the timers need systemd"
  case "${1:-status}" in
    install)
      load_env
      [[ -n "${VULNFLOW_REPORT_TO:-}" ]] ||
        warn "VULNFLOW_REPORT_TO is empty in .env: reports only go to the journal"
      [[ -n "$(find_sendmail)" ]] ||
        warn "no sendmail: install a mail transfer agent (postfix, msmtp-mta, nullmailer)"
      for u in "${REPORT_UNITS[@]}"; do
        sed -e "s|@ROOT@|$ROOT|g" -e "s|@USER@|$(id -un)|g" "deploy/timers/$u" |
          sudo tee "/etc/systemd/system/$u" >/dev/null
      done
      sudo systemctl daemon-reload
      sudo systemctl enable --now "${REPORT_TIMERS[@]}"
      # the monthly PQC report only for a migration owner (#226); otherwise the weekly has it
      if [[ -n "${VULNFLOW_PQC_REPORT_TO:-}" ]]; then
        sudo systemctl enable --now vulnflow-report-pqc.timer
      else
        sudo systemctl disable --now vulnflow-report-pqc.timer 2>/dev/null || true
      fi
      log "Timers installed; first run records a baseline. Try one now: ./vulnflow.sh report weekly"
      ;;
    remove)
      sudo systemctl disable --now "${REPORT_TIMERS[@]}" vulnflow-report-pqc.timer 2>/dev/null || true
      for u in "${REPORT_UNITS[@]}"; do sudo rm -f "/etc/systemd/system/$u"; done
      sudo systemctl daemon-reload
      log "Report timers removed"
      ;;
    status) systemctl list-timers --all 'vulnflow-report-*' 'vulnflow-newsletter-*' ;;
    *) die "usage: ./vulnflow.sh schedule install|remove|status" ;;
  esac
}

# Per-team OSINT newsletter (vulnflow/news.py): weekly, daily (urgent only) or alert <id>
# (now, to the teams it concerns; never scheduled). Feeds and team addresses are in
# machines.toml [news.*]; a team without an address goes into one mail to
# VULNFLOW_REPORT_TO. Each message is handed to the host's sendmail.
cmd_newsletter() {
  local mode="${1:-}" alerts kevlog dir rc=0 sendmail f args=()
  [[ "$mode" == weekly || "$mode" == daily || "$mode" == alert ]] ||
    die "usage: ./vulnflow.sh newsletter weekly|daily|alert <CVE|GHSA|keyword> [--dry-run] [--team T]"
  shift
  load_env
  alerts="$(fetch_alerts)"
  kevlog="$(fetch_data_file kev-new.jsonl)"
  sendmail="$(find_sendmail)"
  dir="$(mktemp -d)"
  [[ -n "$sendmail" ]] && args=(--mail-dir "$dir")
  vulnflow newsletter "$mode" "$@" --alerts "$alerts" --kev-log "$kevlog" ${args[@]+"${args[@]}"} || rc=$?
  for f in "$dir"/*.eml; do
    [[ -e "$f" ]] || continue
    "$sendmail" -t -oi <"$f" || rc=$?
  done
  rm -rf "$alerts" "$kevlog" "$dir"
  return "$rc"
}

# ---- upgrade auto: deploy what the repository pins and the server does not run yet ------
# For the server's update script after `git pull` and glue-up. Per stack (DT, DefectDojo,
# OpenCVE, the chat when installed) `vulnflow upgrade-plan` compares the pinned images (the
# stack's compose files in this repository) and refs (.env.example) with the running
# containers and .env. A stack with something pending: database dump, the same deploy as
# `upgrade`, then its health URL must answer within UPGRADE_HEALTH_WAIT seconds. A stack
# whose postgres would change major version is left alone and reported. The result is mailed
# to VULNFLOW_REPORT_TO when anything was pending (the caller's own output may go nowhere);
# exit 1 when a stack failed, needs a manual upgrade, or the mail could not be sent.
UPGRADE_HEALTH_WAIT=900
UPGRADE_STACKS=(dtrack dojo opencve chat)

upgrade_compose() { # stack: its compose function
  case "$1" in
    dtrack) echo dt_compose ;; dojo) echo dojo_compose ;;
    opencve) echo opencve_compose ;; chat) echo chat_compose ;;
  esac
}

# The stack's compose configuration from the files in this repository: OpenCVE's overlay is
# copied into upstream's checkout only by opencve-prepare, so a new pin is read from here.
upgrade_pinned_config() { # stack
  case "$1" in
    dtrack) dt_compose config --format json ;;
    dojo) dojo_compose config --format json ;;
    opencve)
      opencve_compose -f docker-compose.yaml -f "$ROOT/stacks/opencve/docker-compose.override.yaml" \
        config --format json
      ;;
    chat) chat_compose config --format json ;;
  esac
}

upgrade_installed() { # stack
  case "$1" in
    dojo) [[ -d "$UP/defectdojo" ]] ;;
    opencve) [[ -d "$UP/opencve/docker" ]] ;;
    chat) chat_installed ;;
    *) true ;;
  esac && [[ -n "$("$(upgrade_compose "$1")" ps -aq 2>/dev/null)" ]]
}

# The newest dump of a stack (backup_pg's names sort by their UTC timestamp)
upgrade_last_dump() { # stack
  local dumps=("$ROOT/data/backups/$1-"*.sql.gz)
  [[ -e "${dumps[0]}" ]] && echo "${dumps[${#dumps[@]} - 1]}" || echo "none"
}

upgrade_health_url() { # stack
  case "$1" in
    dtrack) echo "http://localhost:${DT_API_PORT:-8180}/health" ;;
    dojo) echo "http://localhost:${DD_PORT:-8280}/login" ;;
    opencve) echo "$(opencve_local_url)/" ;;
    chat) echo "http://localhost:${MM_PORT:-8065}/api/v4/system/ping" ;;
  esac
}

upgrade_wait_healthy() { # stack
  local url code t0=$SECONDS
  url="$(upgrade_health_url "$1")"
  while ((SECONDS - t0 < UPGRADE_HEALTH_WAIT)); do
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$url" || true)"
    [[ "$code" =~ ^[23] ]] && {
      log "$1: $url answers $code"
      return 0
    }
    sleep 10
  done
  die "$1: $url did not answer within ${UPGRADE_HEALTH_WAIT}s (last: ${code:-none})"
}

# One stack's upgrade, in a subshell with its own `set -e`. dojo/opencve with a new ref go
# through cmd_upgrade (dump, ref into .env, deploy); otherwise dump and the same deploy.
upgrade_stack() { # stack plan-file
  local stack="$1" plan="$2"
  if [[ "$stack" == dojo || "$stack" == opencve ]] && grep -q "^upgrade $stack [A-Z_]*REF " "$plan"; then
    cmd_upgrade "$stack"
  else
    backup_pg "$stack" "$(upgrade_compose "$stack")"
    case "$stack" in
      dtrack) cmd_dtrack_up ;;
      dojo) cmd_dojo_up ;;
      opencve)
        cmd_opencve_prepare
        cmd_opencve_start
        cmd_glue_up # the receiver is attached to OpenCVE's network
        ;;
      chat) cmd_chat_up ;;
    esac
  fi
  upgrade_wait_healthy "$stack"
}

# data/upgrade.lock keeps two upgrades or rebuilds apart; prints the lock directory, which
# the caller removes when done
upgrade_lock() {
  local lock="$ROOT/data/upgrade.lock" pid
  mkdir -p "$ROOT/data"
  if ! mkdir "$lock" 2>/dev/null; then
    pid="$(cat "$lock/pid" 2>/dev/null || true)"
    [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null && die "another upgrade runs (pid $pid)"
    rm -rf "$lock"
    mkdir "$lock" || die "cannot take $lock"
  fi
  echo $$ >"$lock/pid"
  echo "$lock"
}

# ---- Scheduled rebuild of OpenCVE's images ----------------------------------------------
# OpenCVE's webserver and Airflow images are built here from upstream's Dockerfiles. Their
# pins don't change when Debian or a base image ships a fix (the Airflow image's last stage
# runs apt-get upgrade; the webserver starts from python:3.12-slim-trixie), so without a
# rebuild they only collect findings: a build from 2026-11-22 went from 2 to 34 per image in
# four weeks. upgrade auto therefore rebuilds them without the build cache, pulling the base
# images again, once the oldest is VULNFLOW_REBUILD_DAYS days old (default 1; 7 = weekly,
# 0 = never; an hour of slack so the nightly run doesn't slip a day). The same steps as an
# upgrade: dump, opencve-prepare (build patches), build, opencve-start (migrations,
# connections, DAG), glue-up, health check. A rebuild also takes the newest release of every
# Python package upstream leaves unpinned, which has broken the stack before (celery 5.7,
# opencve/opencve#810), so the images it replaces are tagged :previous first and put back
# when the stack doesn't come up healthy.
opencve_built_images() {
  opencve_compose config --format json | python3 -I -c '
import json, sys
c = json.load(sys.stdin)
for name, svc in sorted(c.get("services", {}).items()):
    if "build" in svc:
        print(svc.get("image") or c["name"] + "-" + name)'
}

# Prints the age in days of the oldest built image ("missing" when one isn't there) and
# returns 0 when a rebuild is due
opencve_rebuild_due() {
  local days="${VULNFLOW_REBUILD_DAYS:-1}" img created=()
  [[ "$days" =~ ^[0-9]+$ ]] || die "VULNFLOW_REBUILD_DAYS must be a whole number of days (0 = never)"
  ((days > 0)) || return 1
  for img in $(opencve_built_images); do
    created+=("$(docker image inspect -f '{{.Created}}' "$img" 2>/dev/null || echo missing)")
  done
  ((${#created[@]})) || return 1
  python3 -I - "$days" "${created[@]}" <<'EOF'
import sys
from datetime import datetime, timezone

days, created = int(sys.argv[1]), sys.argv[2:]
if "missing" in created:
    print("missing")
    sys.exit(0)
now = datetime.now(timezone.utc)
age = max((now - datetime.fromisoformat(c[:19]).replace(tzinfo=timezone.utc)).total_seconds()
          for c in created) / 86400
print(f"{age:.1f}")
sys.exit(0 if age >= days - 1 / 24 else 1)
EOF
}

opencve_rebuild() {
  local imgs img rc web0
  [[ -n "$(opencve_compose ps -q --status running webserver 2>/dev/null)" ]] \
    || die "OpenCVE is not running (./vulnflow.sh up first); nothing rebuilt"
  imgs="$(opencve_built_images)"
  [[ -n "$imgs" ]] || die "no OpenCVE images to rebuild"
  backup_pg opencve opencve_compose
  for img in $imgs; do
    docker tag "$img" "$img:previous" 2>/dev/null || true
  done
  log "OpenCVE: rebuilding $(echo "$imgs" | tr '\n' ' ')without the cache"
  set +e
  (
    set -e
    cmd_opencve_prepare
    opencve_compose build --pull --no-cache
    cmd_opencve_start
    cmd_glue_up # the receiver is attached to OpenCVE's network
    upgrade_wait_healthy opencve
  )
  rc=$?
  set -e
  ((rc == 0)) && {
    log "OpenCVE: rebuilt and healthy"
    return 0
  }
  warn "OpenCVE: the rebuild failed (exit $rc); back to the previous images"
  web0="$(opencve_webserver_id)"
  for img in $imgs; do
    docker image inspect "$img:previous" >/dev/null 2>&1 && docker tag "$img:previous" "$img"
  done
  opencve_compose up -d --no-build --wait || warn "OpenCVE did not come back healthy on the previous images"
  recreate_stale opencve_compose
  opencve_fix_nginx "$web0"
  return "$rc"
}

cmd_opencve_rebuild() {
  local lock
  load_env
  lock="$(upgrade_lock)"
  # shellcheck disable=SC2064 # expand now: the path is fixed
  trap "rm -rf '$lock'" EXIT
  opencve_rebuild
}

cmd_upgrade_auto() {
  local dry=0 a stack tmp plan cfg ctr log rc failed=0 sent=0 report="" lock c sendmail status
  for a in "$@"; do
    case "$a" in
      --dry-run) dry=1 ;;
      *) die "usage: ./vulnflow.sh upgrade auto [--dry-run]" ;;
    esac
  done
  load_env
  lock="$(upgrade_lock)"
  tmp="$(mktemp -d)"
  # shellcheck disable=SC2064 # expand now: the paths are fixed
  trap "rm -rf '$tmp' '$lock'" EXIT
  for stack in "${UPGRADE_STACKS[@]}"; do
    upgrade_installed "$stack" || continue
    plan="$tmp/$stack.plan" cfg="$tmp/$stack.json" ctr="$tmp/$stack.containers"
    if ! upgrade_pinned_config "$stack" >"$cfg" 2>"$tmp/$stack.err"; then
      report+="$stack: FAILED to read its compose configuration"$'\n'"$(tail -5 "$tmp/$stack.err")"$'\n\n'
      failed=1
      continue
    fi
    : >"$ctr"
    for c in $("$(upgrade_compose "$stack")" ps -aq 2>/dev/null); do
      docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}{{"\t"}}{{.Config.Image}}' "$c" >>"$ctr"
    done
    vulnflow upgrade-plan "$stack" --config "$cfg" --containers "$ctr" >"$plan"
    [[ -s "$plan" ]] || continue
    sed 's/^/  /' "$plan"
    if grep -q '^manual ' "$plan"; then
      report+="$stack: NOT UPGRADED, needs a person"$'\n'"$(sed 's/^/  /' "$plan")"$'\n\n'
      failed=1
      continue
    fi
    ((dry)) && continue
    log "Upgrading $stack"
    log="$tmp/$stack.log"
    set +e
    (
      set -e
      upgrade_stack "$stack" "$plan"
    ) >"$log" 2>&1
    rc=$?
    set -e
    cat "$log"
    if ((rc == 0)); then
      report+="$stack: upgraded"$'\n'"$(sed 's/^/  /' "$plan")"$'\n'
      report+="  dump: $(upgrade_last_dump "$stack")"$'\n\n'
    else
      failed=1
      report+="$stack: FAILED (exit $rc)"$'\n'"$(sed 's/^/  /' "$plan")"$'\n'
      report+="  dump: $(upgrade_last_dump "$stack")"$'\n'
      report+="  back out: restore the dump into a fresh volume (see backup_pg in vulnflow.sh)"
      report+=" and redeploy the previous pin; last lines of the log:"$'\n'
      report+="$(tail -30 "$log" | sed 's/^/    /')"$'\n\n'
    fi
  done
  # Scheduled rebuild (opencve_rebuild_due), unless OpenCVE failed or waits for a person
  if [[ ! "${VULNFLOW_REBUILD_DAYS:-1}" =~ ^[0-9]+$ ]]; then
    report+="opencve: NOT REBUILT, VULNFLOW_REBUILD_DAYS=$VULNFLOW_REBUILD_DAYS in .env is not a"
    report+=" whole number of days (0 = never)"$'\n\n'
    failed=1
  elif upgrade_installed opencve && ! grep -qE '^opencve: (FAILED|NOT UPGRADED)' <<<"$report" \
    && a="$(opencve_rebuild_due)"; then
    log "OpenCVE: images $a days old, rebuild due (VULNFLOW_REBUILD_DAYS=${VULNFLOW_REBUILD_DAYS:-1})"
    if ((!dry)); then
      log="$tmp/opencve-rebuild.log"
      set +e
      (
        set -e
        opencve_rebuild
      ) >"$log" 2>&1
      rc=$?
      set -e
      cat "$log"
      if ((rc != 0)); then
        failed=1
        report+="opencve: REBUILD FAILED (exit $rc), back on the previous images (:previous)"$'\n'
        report+="  dump: $(upgrade_last_dump opencve)"$'\n'"  last lines of the log:"$'\n'
        report+="$(tail -30 "$log" | sed 's/^/    /')"$'\n\n'
      fi
    fi
  fi
  if ((dry)); then
    [[ -n "$report" ]] && printf '%s' "$report"
    log "dry run: nothing changed"
    return 0
  fi
  if [[ -z "$report" ]]; then
    log "Every stack runs what the repository pins"
    return 0
  fi
  printf '%s' "$report"
  if [[ -n "${VULNFLOW_REPORT_TO:-}" ]]; then
    sendmail="$(find_sendmail)"
    status="done"
    ((failed)) && status=FAILED
    if [[ -n "$sendmail" ]] && printf 'To: %s\nSubject: vulnflow upgrade auto on %s: %s\nContent-Type: text/plain; charset=utf-8\n\n%s' \
      "$VULNFLOW_REPORT_TO" "$(hostname)" "$status" "$report" |
      "$sendmail" -t -oi; then
      sent=1
      log "result mailed to $VULNFLOW_REPORT_TO"
    fi
    ((sent)) || {
      warn "could not mail the result (no sendmail?)"
      failed=1
    }
  else
    warn "VULNFLOW_REPORT_TO is empty: the result above is not mailed"
  fi
  return "$failed"
}

# Upgrade one stack: database dump first, then the same steps as setup, which are safe to
# rerun. dojo/opencve: version = DD_REF/OPENCVE_REF in .env.example (reviewed in the repo,
# AGENTS.md "Bootstrap invariants"), or an explicit one with --now. dtrack: the image tags in
# stacks/dependency-track/docker-compose.yml (Dependabot PRs), so git pull first.
cmd_upgrade() {
  local comp="${1:-}" ver="" now=0 key="" cur pinned a
  [[ $# -gt 0 ]] && shift
  if [[ "$comp" == auto ]]; then
    cmd_upgrade_auto "$@"
    return
  fi
  for a in "$@"; do
    case "$a" in
      --now) now=1 ;;
      -*) die "unknown option $a" ;;
      *) ver="$a" ;;
    esac
  done
  load_env
  case "$comp" in
    dojo) key=DD_REF ;;
    opencve) key=OPENCVE_REF ;;
    dtrack)
      [[ -z "$ver" ]] || die "dtrack follows the image tags in $ROOT/stacks/dependency-track/docker-compose.yml: merge the Dependabot PR and git pull"
      backup_pg dtrack dt_compose
      cmd_dtrack_up
      cmd_status
      return
      ;;
    *) die "usage: ./vulnflow.sh upgrade dojo|opencve|dtrack [version] [--now] | auto [--dry-run]" ;;
  esac
  cur="${!key:-}"
  pinned="$(sed -n "s/^$key=//p" .env.example | tr -d "'\"")"
  if [[ -z "$ver" ]]; then
    ver="$pinned"
  elif [[ "$ver" != "$pinned" && "$now" != 1 ]]; then
    die "$ver is not the reviewed $key in .env.example ($pinned); bump it there after the AGENTS.md checks, or pass --now"
  fi
  [[ "$ver" =~ ^[A-Za-z0-9._-]+$ ]] || die "odd version '$ver'"
  [[ "$ver" != "$cur" ]] || {
    log "$comp already at $ver"
    return
  }
  log "Upgrading $comp: $cur -> $ver"
  case "$comp" in
    dojo)
      backup_pg dojo dojo_compose
      # No container of the old release may run while the initializer migrates: a
      # migration can drop a column the old code still reads (3.6.0 upgrade notes).
      # postgres and valkey keep running; cmd_dojo_up starts the rest on the new images.
      dojo_compose stop nginx uwsgi celerybeat celeryworker
      ;;
    opencve) backup_pg opencve opencve_compose ;;
  esac
  printf '%s=%s\n' "$key" "$ver" | vulnflow env-set
  export "$key=$ver"
  case "$comp" in
    dojo) cmd_dojo_up ;;
    opencve)
      cmd_opencve_prepare
      cmd_opencve_start
      # the receiver is attached to OpenCVE's network
      cmd_glue_up
      ;;
  esac
  cmd_status
  log "$comp at $ver. Back out: $key=$cur in .env, the dump in $ROOT/data/backups, ./vulnflow.sh setup"
}

cmd_setup() {
  local t0=$SECONDS
  cmd_init
  cmd_check
  # Before any container starts: DT's frontend and DefectDojo's uwsgi read the URLs at creation
  ts_prepare || die "cannot resolve VULNFLOW_TS_HOST=$VULNFLOW_TS_HOST (is tailscale up?)"
  log "[1/4] Dependency-Track"
  cmd_dtrack_up
  log "[2/4] DefectDojo"
  cmd_dojo_up
  log "[3/4] OpenCVE (first run: build ~30-60 min + CVE import 10-30 min)"
  cmd_opencve_prepare
  cmd_opencve_start
  cmd_opencve_bootstrap # also starts the glue (receiver + dt2dojo)
  log "[4/4] Inventory sync (DefectDojo product types, DT coverage report)"
  load_env
  vulnflow sync --create-projects || die "inventory sync failed; rerun ./vulnflow.sh setup"
  if [[ -n "$TS_HOST" ]]; then
    log "tailscale serve on $TS_HOST"
    ts_serve on
  fi
  cmd_status
  log "Setup done in $(((SECONDS - t0) / 60)) min."
  print_logins
  log "Still yours: feed SBOMs (docs/sboms.md) and optional VULNFLOW_CHAT_WEBHOOK."
  if [[ -z "$TS_HOST" ]]; then
    log "All ports are bound to 127.0.0.1: reach them over ssh -L or set VULNFLOW_TS_HOST."
  fi
}

case "${1:-}" in
  setup) cmd_setup ;;
  init) cmd_init ;;
  env-sync)
    shift
    vulnflow env-sync "$@"
    ;;
  check) cmd_check ;;
  opencve-prepare) cmd_opencve_prepare ;;
  opencve-start) cmd_opencve_start ;;
  opencve-rebuild) cmd_opencve_rebuild ;;
  opencve-bootstrap) cmd_opencve_bootstrap ;;
  dtrack-up) cmd_dtrack_up ;;
  dt-bootstrap) load_env && vulnflow dt-bootstrap ;;
  dojo-up) cmd_dojo_up ;;
  dd-bootstrap) load_env && vulnflow dd-bootstrap ;;
  glue-up) cmd_glue_up ;;
  chat-up) cmd_chat_up ;;
  tailscale) cmd_tailscale ;;
  all)
    cmd_dtrack_up
    cmd_dojo_up
    cmd_glue_up
    ;;
  status) cmd_status ;;
  check-updates) cmd_check_updates ;;
  dt-acl) cmd_dt_acl ;;
  report) cmd_report "${2:-}" "${3:-}" ;;
  tui) cmd_tui ;;
  schedule) cmd_schedule "${2:-}" ;;
  newsletter)
    shift
    cmd_newsletter "$@"
    ;;
  upgrade)
    shift
    cmd_upgrade "$@"
    ;;
  up) cmd_up ;;
  down) cmd_down ;;
  destroy) cmd_destroy "${2:-}" ;;
  cli)
    shift
    load_env && vulnflow "$@"
    ;;
  # stdout only: no logs, no .env needed
  completion) python3 -m vulnflow --env-file /nonexistent completion --script "$ROOT/vulnflow.sh" ;;
  *)
    sed -n '2,/^set -euo pipefail$/p' "$0" | sed '$d'
    exit 1
    ;;
esac
