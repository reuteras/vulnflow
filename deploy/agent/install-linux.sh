#!/usr/bin/env bash
# Install (or remove) the vulnflow push agent on a Linux server, as the user it should run as.
#
#   deploy/agent/install-linux.sh SOURCE [HOST]   install or update, then enable the timer(s)
#   deploy/agent/install-linux.sh --uninstall     stop and remove the agent
#
# Run it as yourself, not with sudo: the agent runs as the user who installs it (that user
# must be able to read what it scans: be the Homebrew owner for the brew scan, be in the
# docker group for docker containers). sudo is used only for the system files.
#
# SOURCE is the vulnflow server's clone, as an ssh path (vulnflow:containers/vulnflow) or,
# on the vulnflow server itself, a local directory. From there: the agent script, the
# units and this host's bundle (config.json + its own upload-only Dependency-Track key,
# and config-root.json when machines.toml has containers_as = "root"), written by
# `python3 -m vulnflow agent-bundle`. HOST is the name in machines.toml; default: the
# short host name.
#
# Installs:
#   /usr/local/lib/vulnflow-agent/vulnflow-agent.py          root, 644
#   /etc/vulnflow-agent/config.json + key                    the user, 700/600
#   /etc/systemd/system/vulnflow-agent.{service,timer}
#   /etc/systemd/system/vulnflow-agent.service.d/user.conf   User=/Group= of the user
# and with config-root.json, the root instance that scans only containers:
#   /etc/vulnflow-agent-root/config.json + key               root, 700/600
#   /etc/systemd/system/vulnflow-agent-root.{service,timer}
# and when either config scans containers, the root sampler (#225) that records which
# files the containers have loaded (in /var/lib/vulnflow-agent/loaded.json):
#   /etc/systemd/system/vulnflow-agent-sample.{service,timer}
set -euo pipefail
umask 077

LIB=/usr/local/lib/vulnflow-agent
CONF=/etc/vulnflow-agent
CONF_ROOT=/etc/vulnflow-agent-root
UNITS=/etc/systemd/system

die() {
  echo "error: $*" >&2
  exit 1
}

[[ "$(uname -s)" == Linux ]] || die "this installer is for Linux (macOS: install-macos.sh)"
[[ $EUID -ne 0 ]] || die "run as the user the agent should run as, not as root or with sudo"

if [[ "${1:-}" == --uninstall ]]; then
  for u in vulnflow-agent vulnflow-agent-root vulnflow-agent-sample; do
    sudo systemctl disable --now "$u.timer" 2>/dev/null || true
    sudo rm -f "$UNITS/$u.service" "$UNITS/$u.timer"
  done
  sudo rm -rf "$UNITS/vulnflow-agent.service.d" "$LIB" "$CONF" "$CONF_ROOT" /var/lib/vulnflow-agent
  sudo systemctl daemon-reload
  echo "removed the vulnflow agent (revoke its key on the server: python3 -m vulnflow agent-revoke <host>)"
  exit 0
fi

[[ $# -ge 1 && $# -le 2 && "$1" != -* ]] || die "usage: $0 SOURCE [HOST]   or   $0 --uninstall"
src="$1"
host="${2:-$(hostname -s)}"
[[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "unexpected characters in host $host"
user="$(id -un)"
group="$(id -gn)"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

files="scripts/vulnflow-agent.py deploy/agent data/agents/$host"
echo "fetching the agent and the bundle for $host from $src"
if [[ -d "$src" ]]; then
  # on the vulnflow server: the bundle directory is private to the server's user
  # shellcheck disable=SC2086 # three fixed paths, split on purpose
  (cd "$src" && tar -cf - $files) | tar -xf - -C "$tmp" ||
    die "copy failed: is there a bundle for $host? (python3 -m vulnflow agent-bundle $host)"
else
  remote="${src%%:*}"
  path="${src#*:}"
  [[ "$src" == *:* && -n "$remote" && -n "$path" ]] || die "SOURCE must be server:path/to/vulnflow or a directory"
  # both end up in a remote shell command: allow only plain names and paths
  [[ "$path" =~ ^[A-Za-z0-9._/~-]+$ ]] || die "unexpected characters in path $path"
  # shellcheck disable=SC2029 # expanded locally on purpose; both values are validated above
  ssh "$remote" "cd $path && tar -cf - $files" | tar -xf - -C "$tmp" ||
    die "fetch failed: is there a bundle for $host? (python3 -m vulnflow agent-bundle $host on the server)"
fi
bundle="$tmp/data/agents/$host"

/usr/bin/python3 -I - "$bundle" "$host" <<'EOF' || die "the bundle is not for $host, or its configs have the wrong role"
import json, os, sys
d, host = sys.argv[1], sys.argv[2]
want = {"config.json": "user", "config-root.json": "root"}
for name, role in want.items():
    f = os.path.join(d, name)
    if name == "config-root.json" and not os.path.exists(f):
        continue
    cfg = json.load(open(f, encoding="utf-8"))
    if cfg.get("host") != host or cfg.get("role", "user") != role:
        sys.exit(1)
EOF

sudo install -d -m 755 -o root -g root "$LIB"
sudo install -m 644 -o root -g root "$tmp/scripts/vulnflow-agent.py" "$LIB/vulnflow-agent.py"

sudo install -d -m 700 -o "$user" -g "$group" "$CONF"
sudo install -m 600 -o "$user" -g "$group" "$bundle/config.json" "$bundle/key" "$CONF/"
sudo install -m 644 -o root -g root "$tmp/deploy/agent/vulnflow-agent.service" "$tmp/deploy/agent/vulnflow-agent.timer" "$UNITS/"
sudo install -d -m 755 -o root -g root "$UNITS/vulnflow-agent.service.d"
printf '[Service]\nUser=%s\nGroup=%s\n' "$user" "$group" >"$tmp/user.conf"
sudo install -m 644 -o root -g root "$tmp/user.conf" "$UNITS/vulnflow-agent.service.d/user.conf"

timers="vulnflow-agent.timer"
if [[ -f "$bundle/config-root.json" ]]; then
  sudo install -d -m 700 -o root -g root "$CONF_ROOT"
  sudo install -m 600 -o root -g root "$bundle/config-root.json" "$CONF_ROOT/config.json"
  sudo install -m 600 -o root -g root "$bundle/key" "$CONF_ROOT/key"
  sudo install -m 644 -o root -g root "$tmp/deploy/agent/vulnflow-agent-root.service" \
    "$tmp/deploy/agent/vulnflow-agent-root.timer" "$UNITS/"
  timers="$timers vulnflow-agent-root.timer"
else
  # containers_as went back to "user": the root instance goes
  sudo systemctl disable --now vulnflow-agent-root.timer 2>/dev/null || true
  sudo rm -rf "$UNITS/vulnflow-agent-root.service" "$UNITS/vulnflow-agent-root.timer" "$CONF_ROOT"
fi

if /usr/bin/python3 -I - "$bundle" <<'EOF'; then
import json, os, sys
d = sys.argv[1]
for name in ("config.json", "config-root.json"):
    f = os.path.join(d, name)
    if os.path.exists(f) and json.load(open(f, encoding="utf-8")).get("containers"):
        sys.exit(0)
sys.exit(1)
EOF
  sudo install -m 644 -o root -g root "$tmp/deploy/agent/vulnflow-agent-sample.service" \
    "$tmp/deploy/agent/vulnflow-agent-sample.timer" "$UNITS/"
  timers="$timers vulnflow-agent-sample.timer"
else
  sudo systemctl disable --now vulnflow-agent-sample.timer 2>/dev/null || true
  sudo rm -f "$UNITS/vulnflow-agent-sample.service" "$UNITS/vulnflow-agent-sample.timer"
fi

sudo systemctl daemon-reload
# shellcheck disable=SC2086 # up to three unit names
sudo systemctl enable --now $timers

command -v syft >/dev/null || echo "note: syft not found in your PATH; the system, languages and containers scans need it"
/usr/bin/python3 -I "$LIB/vulnflow-agent.py" --config "$CONF/config.json" --dry-run
echo "installed for $user ($timers). Run now: sudo systemctl start vulnflow-agent.service; log: journalctl -u vulnflow-agent"
