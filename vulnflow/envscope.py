"""Which settings from .env each glue container gets.

.env holds every secret (admin passwords, database passwords, the maintenance key, the
VulnCheck token). The receiver, reachable from OpenCVE's network, and dt2dojo get only
what their commands read: `vulnflow glue-env` writes data/glue/<service>.env (mode 600)
from .env, keeping the lines of the keys below verbatim, and the glue compose file uses
those as env_file. vulnflow.sh regenerates them before every glue compose command.

Every setting the code reads has to be listed here: in a service, or in HOST_ONLY when only
commands on the server host read it (tests check that, so a new setting can't silently
go missing in a container). A per-channel webhook (VULNFLOW_CHAT_WEBHOOK_<NAME>, names
from machines.toml) is matched by prefix.
"""

from __future__ import annotations

from pathlib import Path

# load_machines (machines.toml, devices list) and the enricher (serve, dt2dojo's ranking)
_COMMON = ("VULNFLOW_MACHINES", "VULNFLOW_DEVICES")
_ENRICH = (
    "VULNFLOW_ENRICH_KEV",
    "VULNFLOW_ENRICH_EPSS",
    "VULNFLOW_ENRICH_CIRCL",
    "CIRCL_URL",
    "VULNCHECK_API_TOKEN",
)
_CHAT = ("VULNFLOW_CHAT_WEBHOOK", "VULNFLOW_SOC_WEBHOOK", "VULNFLOW_SOC_MIN_TIER", "OPENCVE_URL")

SERVICE_KEYS: dict[str, tuple[str, ...]] = {
    # `vulnflow serve`: the OpenCVE webhook, alerts to chat, triage write-back to OpenCVE
    "receiver": (
        *_COMMON,
        *_ENRICH,
        *_CHAT,
        "VULNFLOW_WEBHOOK_TOKEN",
        "VULNFLOW_PORT",
        "VULNFLOW_OPENCVE_TRIAGE_MAX_TIER",
        "OPENCVE_TOKEN",
        "OPENCVE_API_URL",
        "OPENCVE_ORG",
    ),
    # `vulnflow dt2dojo --loop`: DT -> DefectDojo, prune, triage rules, duplicates, metrics,
    # kev-watch, finding-watch, github-sboms, device-sboms
    "dt2dojo": (
        *_COMMON,
        *_ENRICH,
        *_CHAT,
        "DT_URL",
        "DT_API_KEY",
        "DT_MAINTENANCE_API_KEY",
        "DD_URL",
        "DD_API_KEY",
        "DD_SITE_URL",
        "DT_PUBLIC_UI_URL",
        "DT_PUBLIC_API_URL",
        "DT_UI_PORT",
        "VULNFLOW_WEB_URL",  # finding-watch's link to the start page's triage view
        "VULNFLOW_GITHUB_TOKEN",
        "VULNFLOW_PAGE_WEBHOOK",
        "VULNFLOW_PAGE_FORMAT",
        "VULNFLOW_KEV_WEBHOOK_CISA",
        "VULNFLOW_KEV_WEBHOOK_VULNCHECK",
        "VULNFLOW_GO_REACH",
        "VULNFLOW_DEBIAN_ACCEPT",
        "VULNFLOW_OPENCBOM",
    ),
}
SERVICE_PREFIXES: dict[str, tuple[str, ...]] = {
    "receiver": ("VULNFLOW_CHAT_WEBHOOK_",),
    "dt2dojo": ("VULNFLOW_CHAT_WEBHOOK_",),
}
# the start page: its environment: list in deploy/docker-compose.glue.yml
WEB_KEYS = (
    "OPENCVE_URL",
    "OPENCVE_ADMIN_USER",
    "DT_PUBLIC_UI_URL",
    "DT_PUBLIC_API_URL",
    "DT_UI_PORT",
    "DD_SITE_URL",
    "DD_ADMIN_USER",
    "MM_SITE_URL",
    "MM_ADMIN_USER",
    "VULNFLOW_WEB_PORT",
    "VULNFLOW_WEB_MATTERMOST",
    "VULNFLOW_WEB_URL",
    "VULNFLOW_OIDC_ISSUER",
    "VULNFLOW_WEB_OIDC_SECRET",
    "VULNFLOW_WEB_SESSION_KEY",
    "DT_WEB_API_KEY",
)
# read only by commands on the server host (bootstraps, reports, TUI, agent bundles), or
# set by vulnflow.sh / a compose overlay and never taken from .env
HOST_ONLY = (
    "DT_ADMIN_PASSWORD",
    "DT_OSV_ECOSYSTEMS",
    "DT_TELEMETRY",
    "DD_ADMIN_PASSWORD",
    "DD_ADMIN_USER",
    "MM_ADMIN_PASSWORD",
    "MM_ADMIN_USER",
    "MM_SITE_URL",
    "MM_URL",
    "MM_PORT",
    "OPENCVE_ADMIN_USER",
    "VULNFLOW_AGENT_DT_URL",
    "VULNFLOW_REPORT_TO",
    "VULNFLOW_PQC_REPORT_TO",
    "VULNFLOW_REBUILD_DAYS",
    "VULNFLOW_WEBHOOK_URL",
    "VULNFLOW_WEB_PORT",
    "VULNFLOW_WEB_MATTERMOST",
    "VULNFLOW_CHAT_HOOK_BASE",
    "VULNFLOW_OIDC_ISSUER",
    "OPENCVE_OIDC_SECRET",
)


def wanted(service: str, key: str) -> bool:
    return key in SERVICE_KEYS[service] or key.startswith(SERVICE_PREFIXES.get(service, ()))


def scoped_lines(env_text: str, service: str) -> list[str]:
    """The KEY=VALUE lines of .env that `service` gets, verbatim (compose parses them as it
    would .env)."""
    out = []
    for raw in env_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key = line.partition("=")[0].strip()
        if key.startswith("export "):
            key = key[len("export ") :].strip()
        if wanted(service, key):
            out.append(line)
    return out


def write_glue_env(env_file: str | Path, out_dir: str | Path) -> list[Path]:
    """data/glue/<service>.env for each service (dir 700, files 600)."""
    text = Path(env_file).read_text(encoding="utf-8")
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    d.chmod(0o700)
    written = []
    for service in SERVICE_KEYS:
        f = d / f"{service}.env"
        f.touch(mode=0o600, exist_ok=True)
        f.chmod(0o600)
        lines = scoped_lines(text, service)
        f.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
        written.append(f)
    return written
