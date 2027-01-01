"""CLI: python -m vulnflow {sync,dt2dojo,serve,enrich,patches,debian,vendor,disputed,
ignore,unignore,upload-sbom,machines,agent-bundle,agent-revoke,dt-bootstrap,dd-bootstrap,opencve-bootstrap,
opencve-webhook-input,env-set,glue-env,dt-acl,access-policy,oidc-clients,check-updates}"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from dataclasses import asdict
from datetime import UTC, date, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .clients import OSV, DefectDojo, DependencyTrack, OpenCVE, project_label
from .config import (
    ChatChannel,
    Inventory,
    Machines,
    add_subscriptions,
    chat_channel_warnings,
    env,
    env_flag,
    load_dotenv,
    load_inventory,
    load_machines,
)
from .intel import CISA, VULNCHECK, Enricher, KevCache, VulnCheckKev, vuln_ids
from .jobs import dt_to_dojo, sync_inventory
from .priority import assess
from .ranking import Ranked, Ranker

if TYPE_CHECKING:
    from collections.abc import Callable

    from .net import Http
    from .web import Service


def _enricher(data_dir: Path) -> Enricher:
    return Enricher(
        cache_dir=data_dir,
        use_kev=env_flag("VULNFLOW_ENRICH_KEV"),
        use_epss=env_flag("VULNFLOW_ENRICH_EPSS"),
        use_circl=env_flag("VULNFLOW_ENRICH_CIRCL"),
        circl_url=env("CIRCL_URL", "https://vulnerability.circl.lu"),
        vulncheck_token=env("VULNCHECK_API_TOKEN"),
    )


def _kev_cache(data_dir: Path, ttl_seconds: int = 6 * 3600) -> KevCache:
    """CISA KEV, plus VulnCheck KEV when VULNCHECK_API_TOKEN is set (intel.py)."""
    token = env("VULNCHECK_API_TOKEN")
    vulncheck = VulnCheckKev(data_dir, token) if token.strip() else None
    return KevCache(data_dir, ttl_seconds=ttl_seconds, vulncheck=vulncheck)


def _opencve() -> OpenCVE | None:
    if not env("OPENCVE_TOKEN"):
        print("  skip  OpenCVE (OPENCVE_TOKEN not set)")
        return None
    # OPENCVE_API_URL: how *this process* reaches OpenCVE (the receiver container uses the
    # OpenCVE docker network); OPENCVE_URL stays the browser-facing URL used in chat links.
    base = env("OPENCVE_API_URL") or env("OPENCVE_URL", "http://localhost")
    return OpenCVE(base, env("OPENCVE_ORG", required=True), env("OPENCVE_TOKEN"))


def _dtrack(required: bool = False) -> DependencyTrack | None:
    if not env("DT_API_KEY", required=required):
        print("  skip  Dependency-Track (DT_API_KEY not set)")
        return None
    return DependencyTrack(env("DT_URL", "http://localhost:8180"), env("DT_API_KEY"))


def _dojo(required: bool = False) -> DefectDojo | None:
    if not env("DD_API_KEY", required=required):
        print("  skip  DefectDojo (DD_API_KEY not set)")
        return None
    return DefectDojo(env("DD_URL", "http://localhost:8280"), env("DD_API_KEY"))


def _dt_bootstrap(env_file: str, team_name: str, wait: float) -> int:
    from .bootstrap import BootstrapError, bootstrap_dtrack, new_secret, set_env_values

    admin_pw = env("DT_ADMIN_PASSWORD")
    if not admin_pw:
        # Persist before use so a crash mid-way can't lose the new admin password
        admin_pw = new_secret()
        set_env_values(env_file, {"DT_ADMIN_PASSWORD": admin_pw})
        print(f"  gen   DT_ADMIN_PASSWORD written to {env_file}")
    try:
        res = bootstrap_dtrack(
            env("DT_URL", "http://localhost:8180"),
            admin_password=admin_pw,
            team_name=team_name,
            existing_key=env("DT_API_KEY"),
            osv_ecosystems=tuple(
                e.strip()
                for e in env("DT_OSV_ECOSYSTEMS", "Debian,PyPI,crates.io").split(",")
                if e.strip()
            ),
            telemetry=env_flag("DT_TELEMETRY", default=False),
            wait_timeout=wait,
        )
    except BootstrapError as e:
        print(f"  error {e}", file=sys.stderr)
        return 1
    print(
        f"  {'set ' if res.changed_admin_password else 'ok  '}  admin password "
        f"(DT_ADMIN_PASSWORD in {env_file})"
    )
    print(f"  {'new ' if res.created_team else 'ok  '}  team '{team_name}' {res.team_uuid}")
    if res.api_key:
        set_env_values(env_file, {"DT_API_KEY": res.api_key})
        print(f"  new   API key written to {env_file} as DT_API_KEY")
    else:
        print("  ok    existing DT_API_KEY still valid")
    if res.osv.startswith("failed"):
        print(
            f"  warn  OSV source not configured ({res.osv}); enable it in the DT UI "
            "(see docs/install.md 'After setup')",
            file=sys.stderr,
        )
    else:
        print(f"  {'set ' if res.osv.startswith('updated') else 'ok  '}  OSV source: {res.osv}")
    if res.telemetry.startswith("failed"):
        print(
            f"  warn  telemetry not set ({res.telemetry}); set it in the DT UI under "
            "Administration (DT_TELEMETRY in .env)",
            file=sys.stderr,
        )
    else:
        print(
            f"  {'set ' if res.telemetry.startswith('turned') else 'ok  '}  "
            f"telemetry: {res.telemetry} (DT_TELEMETRY)"
        )
    from .bootstrap import DT_MAINTENANCE_TEAM, dt_admin_http, maintenance_key

    try:
        admin = dt_admin_http(env("DT_URL", "http://localhost:8180"), admin_pw)
        key, new = maintenance_key(admin, env("DT_MAINTENANCE_API_KEY"))
    except BootstrapError as e:
        print(f"  error {DT_MAINTENANCE_TEAM}: {e}", file=sys.stderr)
        return 1
    if new:
        set_env_values(env_file, {"DT_MAINTENANCE_API_KEY": key})
        print(f"  new   {DT_MAINTENANCE_TEAM} key written to {env_file} as DT_MAINTENANCE_API_KEY")
    else:
        print(f"  ok    existing DT_MAINTENANCE_API_KEY still valid ({DT_MAINTENANCE_TEAM})")
    from .bootstrap import DT_WEB_TEAM, web_key

    try:
        key, new = web_key(admin, env("DT_WEB_API_KEY"))
    except BootstrapError as e:
        print(f"  error {DT_WEB_TEAM}: {e}", file=sys.stderr)
        return 1
    if new:
        set_env_values(env_file, {"DT_WEB_API_KEY": key})
        print(
            f"  new   {DT_WEB_TEAM} key (read-only, start page) written to {env_file} as DT_WEB_API_KEY"
        )
    else:
        print(f"  ok    existing DT_WEB_API_KEY still valid ({DT_WEB_TEAM})")
    return 0


def _kev_watch(inv: Inventory, dt: DependencyTrack | None, data_dir: Path, dry_run: bool) -> int:
    """`kev-watch` (and every dt2dojo round): new KEV entries -> chat, see kevwatch.py."""
    from .kevwatch import CATALOG_CHANNELS, STATE_FILE, Finding, watch
    from .patches import open_findings
    from .receiver import chat_sender

    if not env_flag("VULNFLOW_ENRICH_KEV"):
        print("  skip  kev-watch (VULNFLOW_ENRICH_KEV=0)")
        return 0
    try:
        cache = _kev_cache(data_dir, ttl_seconds=3600)
        index = cache.index()
        catalogs = cache.by_source()
    except Exception as e:
        print(f"  error kev-watch: KEV catalog unavailable: {e}", file=sys.stderr)
        return 1

    def findings() -> list[Finding]:
        if dt is None:
            return []
        errors: list[str] = []
        out: list[Finding] = []
        for team, p, f in open_findings(inv, dt, None, errors):
            c, v = f.get("component") or {}, f.get("vulnerability") or {}
            component = f"{c.get('name', '')} {c.get('version', '')}"
            # every id: a new KEV entry (a CVE) must match a finding DT filed as GO-/GHSA-/...
            for vid in vuln_ids(v):
                out.append((team, project_label(p.name, p.version), component, vid))
        if errors:
            raise RuntimeError("; ".join(errors[:3]))
        return out

    team_hook, soc_hook = env("VULNFLOW_CHAT_WEBHOOK"), env("VULNFLOW_SOC_WEBHOOK")
    res = watch(
        inv,
        index,
        data_dir / STATE_FILE,
        findings,
        chat_sender(team_hook) if team_hook else None,
        chat_sender(soc_hook) if soc_hook else None,
        catalogs=catalogs,
        catalog_send={
            source: chat_sender(env(key)) for source, (key, _) in CATALOG_CHANNELS.items() if env(key)
        },
        opencve_url=env("OPENCVE_URL"),
        dry_run=dry_run,
    )
    if res.baseline:
        print(
            f"  ok    kev-watch: first run, {res.baseline} KEV entries recorded, nothing "
            f"posted ({', '.join(res.baseline_sources)})"
        )
    for h in res.new:
        print(f"  new   {h.cve} {h.vendor} {h.product} ({h.source} KEV) -> {h.where()}")
    for source, n in sorted(res.channel_baseline.items()):
        print(f"  ok    kev-watch: {source} KEV channel, first run, {n} entries recorded")
    for source, hits in sorted(res.channel_new.items()):
        print(f"  new   {source} KEV channel: {len(hits)} entries")
    if not (res.baseline or res.new or res.channel_baseline or res.channel_new):
        print("  ok    kev-watch: nothing new in KEV")
    for msg in res.errors:
        print(f"  error kev-watch: {msg}", file=sys.stderr)
    return 1 if res.errors else 0


def _finding_watch(
    inv: Inventory,
    ranked: list[Ranked],
    data_dir: Path,
    dry_run: bool,
    channels: list[ChatChannel] | None = None,
) -> int:
    """`finding-watch` (and every dt2dojo round): new P1/P2 findings to chat, P1 on critical
    assets to paging, see findwatch.py. channels: [chat.*] from machines.toml."""
    from datetime import date, timedelta

    from .disputed import NvdFeeds, any_version_reason
    from .findwatch import CHAT_PREFIX, STATE_FILE, Sender, page_sender, watch
    from .holdback import FILE as HELD_FILE
    from .holdback import REASON_TEXT, HeldRecord
    from .patches import cve_id
    from .receiver import chat_sender
    from .web import browser_url

    # NVD data errors (every version of a product listed as vulnerable, CVE older than two
    # years, as `disputed` flags them) are held back: only the cached NVD indexes, no download
    nvd = NvdFeeds(data_dir, offline=True)
    cutoff = date.today() - timedelta(days=round(2 * 365.25))
    held = HeldRecord.load(data_dir / HELD_FILE)  # what the round held back (#225)

    def hold(r: Ranked) -> str | None:
        held_why = held.reason(r.component_uuid, r.vuln_id, r.kev)
        if held_why and held_why != "client":  # clients' findings still reach chat, as before
            return "held back: " + REASON_TEXT.get(held_why, held_why)
        ids = dict.fromkeys(i for i in (cve_id(r.vuln_id), *map(cve_id, r.aliases)) if i)
        for cve in ids:  # a GHSA finding: its CVE alias
            why = any_version_reason(nvd, cve, r.cpe, r.version, cutoff)
            if why:
                return why
        return None

    chat: dict[str, Sender | None] = {
        CHAT_PREFIX + c.name: chat_sender(env(c.webhook_env))
        for c in channels or []
        if env(c.webhook_env)
    }

    team_hook, soc_hook = env("VULNFLOW_CHAT_WEBHOOK"), env("VULNFLOW_SOC_WEBHOOK")
    page_hook = env("VULNFLOW_PAGE_WEBHOOK")
    page_fmt = env("VULNFLOW_PAGE_FORMAT", "json") or "json"
    if page_fmt not in ("json", "text"):
        print(
            f"  error finding-watch: VULNFLOW_PAGE_FORMAT must be json or text, not {page_fmt!r}",
            file=sys.stderr,
        )
        return 1
    res = watch(
        inv,
        ranked,
        data_dir / STATE_FILE,
        {
            "team": chat_sender(team_hook) if team_hook else None,
            "soc": chat_sender(soc_hook) if soc_hook else None,
            "page": page_sender(page_hook, page_fmt) if page_hook else None,
            **chat,
        },
        soc_min_tier=int(env("VULNFLOW_SOC_MIN_TIER", "1") or 1),
        opencve_url=env("OPENCVE_URL"),
        defectdojo_url=env("DD_SITE_URL"),
        dependency_track_url=_dt_ui_url(),
        triage_url=browser_url(env("VULNFLOW_WEB_URL")),
        dry_run=dry_run,
        channels=channels,
        hold=hold,
    )
    for r, why in res.held:
        print(
            f"  held  finding-watch: [{r.tier_name}] {r.vuln_id} {r.team}/{r.where} {r.component}: {why}"
        )
    for channel, n in sorted(res.baseline.items()):
        print(f"  ok    finding-watch {channel}: {n} finding(s) recorded, not posted")
    for channel, notices in sorted(res.sent.items()):
        tag = " [dry run]" if dry_run else ""
        for x in notices:
            r = x.finding
            print(
                f"  new   {channel}: [{r.tier_name}] {r.vuln_id} {r.team}/{r.where} {r.component}{tag}"
            )
    if not res.baseline and not res.sent:
        print("  ok    finding-watch: no new P1/P2 findings")
    for msg in res.errors:
        print(f"  error finding-watch: {msg}", file=sys.stderr)
    return 1 if res.errors else 0


def _device_sboms(
    a: argparse.Namespace,
    inv: Inventory,
    dt: DependencyTrack,
    machines: Machines,
    *,
    dry_run: bool,
    force: bool,
) -> int:
    """`device-sboms` (and every dt2dojo round): the device list, see devices.py."""
    from .devices import STATE_FILE, import_devices

    res = import_devices(machines, inv, dt, Path(a.data_dir) / STATE_FILE, dry_run=dry_run, force=force)
    for line in res.uploaded:
        print(f"  upl   device {line}")
    if res.unchanged:
        print(f"  ok    devices: {len(res.unchanged)} already uploaded today")
    for msg in res.errors:
        print(f"  error device {msg}", file=sys.stderr)
    return 1 if res.errors else 0


def _github_sboms(
    a: argparse.Namespace, inv: Inventory, dt: DependencyTrack, *, dry_run: bool, force: bool
) -> int:
    """`github-sboms` (and every dt2dojo round): SBOMs from GitHub releases, see github.py."""
    from .github import STATE_FILE, GitHub, pull

    machines = load_machines(a.machines, inv.teams)
    if not machines.github:
        return 0
    res = pull(
        machines,
        inv,
        GitHub(env("VULNFLOW_GITHUB_TOKEN")),
        dt,
        Path(a.data_dir) / STATE_FILE,
        dry_run=dry_run,
        force=force,
    )
    for line in res.uploaded:
        print(f"  upl   github {line}")
    if res.unchanged:
        print(f"  ok    github: {', '.join(res.unchanged)} already uploaded today")
    for msg in res.errors:
        print(f"  error github {msg}", file=sys.stderr)
    return 1 if res.errors else 0


def _dt_ui_url() -> str:
    """The Dependency-Track UI as the browser reaches it: DT_PUBLIC_UI_URL, else
    DT_PUBLIC_API_URL with the UI port (the tailscale serve setup gives both the same host)."""
    from urllib.parse import urlsplit, urlunsplit

    if env("DT_PUBLIC_UI_URL"):
        return env("DT_PUBLIC_UI_URL")
    api = env("DT_PUBLIC_API_URL")
    if not api:
        return ""
    u = urlsplit(api)
    host = u.hostname or ""
    return urlunsplit((u.scheme, f"{host}:{env('DT_UI_PORT', '8181') or '8181'}", "", "", ""))


def _start_page_services() -> list[Service]:
    """The start page's cards from the browser-facing URLs in .env (vulnflow.sh writes them
    for VULNFLOW_TS_HOST); Mattermost only with VULNFLOW_WEB_MATTERMOST=1, which the chat
    overlay sets (the web container gets no webhook URLs or other secrets)."""
    from .web import Service

    services = [
        Service(
            "OpenCVE",
            env("OPENCVE_URL", "http://localhost"),
            "CVE feed, subscriptions and alerts per team",
            env("OPENCVE_ADMIN_USER", "admin") or "admin",
        ),
        Service(
            "Dependency-Track",
            _dt_ui_url(),
            "SBOMs of hosts, devices and repositories, and their findings",
            "admin",
        ),
        Service(
            "DefectDojo",
            env("DD_SITE_URL"),
            "Findings per team (product type) for triage",
            env("DD_ADMIN_USER", "admin") or "admin",
        ),
    ]
    if env("VULNFLOW_WEB_MATTERMOST") == "1":
        services.append(
            Service(
                "Mattermost",
                env("MM_SITE_URL"),
                "Alert channels",
                env("MM_ADMIN_USER", "admin") or "admin",
            )
        )
    return services


def _kev_index(data_dir: Path) -> dict[str, dict]:
    """The cached KEV catalog (CISA, plus VulnCheck with a token): CVE id -> entry; empty
    when off or unavailable."""
    if not env_flag("VULNFLOW_ENRICH_KEV"):
        return {}
    try:
        return _kev_cache(data_dir).index()
    except Exception as e:
        logging.getLogger(__name__).warning("KEV list unavailable: %s", e)
        return {}


def _ranker(inv: Inventory, dt: DependencyTrack, data_dir: Path, machines: Machines) -> Ranker:
    """Everything ranking needs, for dt2dojo's tiers in DefectDojo (dojo_tiers.py)."""
    from .ranking import VECTOR_FILE, VectorCache

    return Ranker(inv.rules, _kev_index(data_dir), VectorCache(dt, data_dir / VECTOR_FILE), machines)


def _read_lines(path: Path | None) -> list[str]:
    if path is None:
        return []
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []


def _newsletter(a: argparse.Namespace, inv: Inventory, data_dir: Path) -> int:
    """`newsletter weekly|daily|alert <id>` (news.py)."""
    import socket

    from . import news
    from . import report as rp
    from .kevwatch import followers
    from .patches import open_findings

    if a.mode == "alert" and not a.ident:
        print("  error newsletter alert needs an id: a CVE, a GHSA id or a keyword", file=sys.stderr)
        return 2
    unknown = [t for t in a.team if t not in inv.teams]
    if unknown:
        print(f"  error unknown team(s) {unknown}; choose from {sorted(inv.teams)}", file=sys.stderr)
        return 2
    machines = load_machines(a.machines, inv.teams)
    add_subscriptions(inv, machines)
    errors: list[str] = []
    items, feed_errors = news.fetch_feeds(machines.news_feeds.values())
    errors += feed_errors
    findings: list[tuple[str, str, str, str]] = []
    dt = _dtrack() if env("DT_API_KEY") else None
    if dt is not None:
        for team, p, f in open_findings(inv, dt, None, errors):
            c, v = f.get("component") or {}, f.get("vulnerability") or {}
            findings.append(
                (
                    team,
                    project_label(p.name, p.version),
                    str(c.get("name", "")),
                    str(v.get("vulnId", "")),
                )
            )
    kev_index: dict[str, dict] = {}
    if env_flag("VULNFLOW_ENRICH_KEV"):
        try:
            kev_index = _kev_cache(data_dir).index()
        except Exception as e:
            errors.append(f"KEV catalog: {e}")
    alerts = news.jsonl(_read_lines(a.alerts))
    profiles = news.build_profiles(inv, machines, findings, alerts)
    now = datetime.now(UTC)
    if a.mode == "alert":
        letters = news.alert(
            a.ident,
            inv,
            machines,
            profiles,
            items,
            kev_index,
            findings,
            teams=a.team or None,
            followers=lambda vendor: followers(inv, vendor),
        )
        heading = f"vulnflow alert: {a.ident}"
    else:
        seen_path = data_dir / news.STATE_FILE
        seen = news.load_seen(seen_path)
        letters = news.newsletter(
            a.mode,
            inv,
            machines,
            profiles,
            items,
            kev_index,
            seen,
            alerts=alerts,
            kev_log=news.jsonl(_read_lines(a.kev_log)),
            ledger=news.jsonl(_read_lines(data_dir / "ignored.jsonl")),
            teams=a.team or None,
            now=now,
        )
        heading = f"vulnflow {a.mode} newsletter"
        if not a.dry_run:
            mode_seen = seen.setdefault(a.mode, {})
            for letter in letters:
                for k in letter.sent_keys:
                    mode_seen.setdefault(k, now.isoformat(timespec="seconds"))
            news.save_seen(seen_path, seen, now)
    # one message per team with its own address; the others together to VULNFLOW_REPORT_TO
    fallback = env("VULNFLOW_REPORT_TO")
    groups: dict[str, list[tuple[str, list[rp.Section]]]] = {}
    for letter in letters:
        to = machines.news_teams[letter.team].to if letter.team in machines.news_teams else ""
        groups.setdefault(to or fallback, []).append((letter.team, letter.sections))
    host = socket.gethostname().split(".")[0]
    for n, (to, parts) in enumerate(sorted(groups.items())):
        names = ", ".join(inv.teams[t].display_name for t, _ in parts)
        sections = [
            rp.Section(
                f"{inv.teams[t].display_name}: {s.title}" if len(parts) > 1 else s.title,
                s.blocks,
                s.notable,
            )
            for t, ss in parts
            for s in ss
        ]
        title = f"{heading} for {names}"
        if a.mail_dir is not None and to:
            a.mail_dir.mkdir(parents=True, exist_ok=True)
            eml = rp.mime_message(
                a.mode, sections, to, host, now, heading=title, subject_line=f"{title} ({host})"
            )
            (a.mail_dir / f"{n:02d}.eml").write_text(eml.as_string(), encoding="utf-8")
            print(f"  mail  {title} -> {to}", file=sys.stderr)
        else:
            print(rp.render_markdown(a.mode, sections, now, heading=title))
    if not letters:
        print(f"  ok    newsletter {a.mode}: nothing to send", file=sys.stderr)
    for msg in errors:
        print(f"  error newsletter: {msg}", file=sys.stderr)
    return 1 if errors else 0


def _priorities(a: argparse.Namespace, inv: Inventory, data_dir: Path) -> int:
    """`priorities`: findings by tier (ranking.py)."""
    from .compliance import client_projects, is_hidden
    from .holdback import FILE as HELD_FILE
    from .holdback import HeldRecord
    from .holdback import counts as reason_counts
    from .holdback import summary as held_summary
    from .ranking import VECTOR_FILE, VectorCache, rank_findings

    if a.team and a.team not in inv.teams:
        print(f"  error unknown team {a.team!r}; choose from {sorted(inv.teams)}", file=sys.stderr)
        return 2
    dt = _dtrack(required=True)
    if dt is None:  # unreachable: required=True exits first
        return 2
    errors: list[str] = []
    machines = load_machines(a.machines, inv.teams)
    rows = rank_findings(
        inv,
        dt,
        _kev_index(data_dir),
        VectorCache(dt, data_dir / VECTOR_FILE),
        errors,
        a.team,
        machines=machines,
    )
    max_tier = 4 if a.all else a.tier
    rows = [r for r in rows if r.tier <= max_tier]
    clients = frozenset() if a.all else client_projects(machines)
    on_clients = sum(1 for r in rows if is_hidden(r.project, r.tier, r.kev, clients))
    rows = [r for r in rows if not is_hidden(r.project, r.tier, r.kev, clients)]
    # what the last dt2dojo round held back (#225), unless --all
    held = HeldRecord() if a.all else HeldRecord.load(data_dir / HELD_FILE)
    held_back = [held.reason(r.component_uuid, r.vuln_id, r.kev) for r in rows]
    rows = [r for r, why in zip(rows, held_back, strict=True) if not why]
    if a.json:
        print(json.dumps([asdict(r) for r in rows], indent=2))
    else:
        for r in rows:
            print(
                f"{r.tier_name:<10} {r.vuln_id:<20} {r.team}/{r.where}: {r.component} {r.version}"
                f" | {'; '.join(r.reasons)}"
            )
        counts = {t: sum(1 for r in rows if r.tier == t) for t in (1, 2, 3, 4)}
        print(
            "  " + ", ".join(f"P{t}: {n}" for t, n in counts.items() if t <= max_tier), file=sys.stderr
        )
        if max_tier < 4:
            print(f"  P{max_tier + 1}-P4 not shown: --all lists them", file=sys.stderr)
        if on_clients:
            print(
                f"  {on_clients} on clients (neither KEV nor P1) not shown: --all lists them",
                file=sys.stderr,
            )
        if any(held_back):
            print(f"  {held_summary(reason_counts(held_back))}: --all lists them", file=sys.stderr)
        if held.problem:
            print(f"  warning {held.problem}", file=sys.stderr)
    for msg in errors:
        print(f"  error {msg}", file=sys.stderr)
    return 1 if errors else 0


def _maintenance_dt() -> DependencyTrack | None:
    key = env("DT_MAINTENANCE_API_KEY")
    return DependencyTrack(env("DT_URL", "http://localhost:8180"), key) if key else None


def _mm_bootstrap(env_file: str, wait: float, machines: Machines) -> int:
    from .bootstrap import BootstrapError, bootstrap_mattermost, set_env_values
    from .kevwatch import CATALOG_CHANNELS

    extra = tuple(machines.chat_channels)  # [chat.*]: a channel per noisy product
    # a channel per KEV catalog: CISA's, and VulnCheck's with a token (a removed token
    # leaves its channel alone; kev-watch just stops posting there)
    kev: list[tuple[str, str]] = []
    if env_flag("VULNFLOW_ENRICH_KEV"):
        kev.append(CATALOG_CHANNELS[CISA])
        if env("VULNCHECK_API_TOKEN").strip():
            kev.append(CATALOG_CHANNELS[VULNCHECK])

    try:
        urls = bootstrap_mattermost(
            env("MM_URL", f"http://localhost:{env('MM_PORT', '8065')}"),
            admin_user=env("MM_ADMIN_USER", "admin"),
            admin_password=env("MM_ADMIN_PASSWORD", required=True),
            channels=("alerts", "soc", *extra, *(c for _, c in kev)),
            wait_timeout=wait,
        )
    except BootstrapError as e:
        print(f"  error {e}", file=sys.stderr)
        return 1
    keys = [("VULNFLOW_CHAT_WEBHOOK", "alerts"), ("VULNFLOW_SOC_WEBHOOK", "soc")]
    keys += [(machines.chat_channels[c].webhook_env, c) for c in extra]
    keys += kev
    for key, channel in keys:
        if env(key) == urls[channel]:
            print(f"  ok    {key} already points at Mattermost's {channel} channel")
        else:
            set_env_values(env_file, {key: urls[channel]})
            print(f"  set   {key} in {env_file} (Mattermost, channel {channel})")
    return 0


def _dd_bootstrap(env_file: str, wait: float) -> int:
    from .bootstrap import BootstrapError, bootstrap_defectdojo, set_env_values

    try:
        key = bootstrap_defectdojo(
            env("DD_URL", "http://localhost:8280"),
            admin_user=env("DD_ADMIN_USER", "admin"),
            admin_password=env("DD_ADMIN_PASSWORD", required=True),
            existing_key=env("DD_API_KEY"),
            wait_timeout=wait,
        )
    except BootstrapError as e:
        print(f"  error {e}", file=sys.stderr)
        return 1
    if key:
        set_env_values(env_file, {"DD_API_KEY": key})
        print(f"  new   API v2 key written to {env_file} as DD_API_KEY")
    else:
        print("  ok    existing DD_API_KEY still valid")
    return 0


def _opencve_bootstrap(inv: Inventory) -> int:
    oc = _opencve()
    if oc is None:
        print("  error OPENCVE_TOKEN missing; run ./vulnflow.sh opencve-bootstrap", file=sys.stderr)
        return 1
    rep = sync_inventory(inv, opencve=oc, dtrack=None, dojo=None, create_projects=True)
    rep.print()
    return 1 if rep.errors else 0


def opencve_webhook_input(inv: Inventory, webhook_url: str, token: str, org: str) -> str:
    """First line for stacks/opencve/bootstrap_webhooks.py (a Python assignment, VF = {...}).

    The webhook is created through Django because OpenCVE v3.1.0's API rejects every
    private URL (see that script). json.dumps output is a valid Python literal here: only
    strings, a list and dicts, no true/false/null."""
    spec = {
        "org": org,
        "projects": sorted({t.opencve_project for t in inv.teams.values()}),
        "name": "vulnflow",
        "url": webhook_url,
        "headers": {"X-Vulnflow-Token": token},
    }
    return "VF = " + json.dumps(spec)


def _env_set(env_file: str) -> int:
    """KEY=VALUE lines on stdin -> .env (keeps secrets off the command line)."""
    from .bootstrap import set_env_values

    values = {}
    for line in sys.stdin.read().splitlines():
        if line.strip():
            k, sep, v = line.partition("=")
            if not sep:
                print(f"  error expected KEY=VALUE, got {k!r}", file=sys.stderr)
                return 2
            values[k.strip()] = v
    try:
        set_env_values(env_file, values)
    except ValueError as e:
        print(f"  error {e}", file=sys.stderr)
        return 2
    return 0


def _env_sync(env_file: str, example: str, dry_run: bool) -> int:
    """`env-sync`: new keys from .env.example into .env (bootstrap.sync_env). Silent when
    there is nothing to add and nothing unknown."""
    from .bootstrap import sync_env

    try:
        added, unknown = sync_env(example, env_file, dry_run=dry_run)
    except FileNotFoundError as e:
        print(f"  error {e.filename} not found", file=sys.stderr)
        return 2
    verb = "would add" if dry_run else "added"
    for key in added:
        print(f"  {'new ' if not dry_run else 'plan'}  {key} {verb} to {env_file} from {example}")
    for key in unknown:
        print(f"  note  {key} is in {env_file} but not in {example} (left as is)")
    return 0


def _selection_args(p: argparse.ArgumentParser, reason: bool) -> None:
    """--component/--vuln/--version/--project/--team (#189): pick findings like a [triage.*]
    rule matches them, instead of a review file."""
    g = p.add_argument_group("selection (instead of --from)")
    g.add_argument("--component", default=None, help="component name, case-insensitive")
    g.add_argument(
        "--vuln",
        action="append",
        default=[],
        metavar="ID",
        help="vulnerability id (aliases match too); repeat or comma-separate",
    )
    g.add_argument("--version", action="append", default=[], help="only these component versions")
    g.add_argument(
        "--project",
        action="append",
        default=[],
        metavar="PATTERN",
        help="project name glob, e.g. 'host:web*'",
    )
    g.add_argument("--team", action="append", default=[], help="only these teams")
    if reason:
        g.add_argument("--reason", default=None, help="why: becomes the analysis comment")


def _split(values: list[str]) -> list[str]:
    return [x.strip() for v in values for x in v.split(",") if x.strip()]


def _selected(a: argparse.Namespace) -> bool:
    return bool(a.component or a.vuln or a.version or a.project or a.team)


def _ignore_selection(a: argparse.Namespace, inv: Inventory) -> list[dict[str, Any]] | None:
    """Rows for `ignore --component ... --vuln ... --reason ...`; None after an error."""
    from .config import TriageRule
    from .rules import select_rows

    if a.review is not None:
        print("  error use either --from or a selection (--component/--vuln), not both", file=sys.stderr)
        return None
    vulns = _split(a.vuln)
    reason = " ".join(str(a.reason or "").split())
    if not a.component or not vulns or not reason:
        print("  error a selection needs --component, --vuln and --reason", file=sys.stderr)
        return None
    dt = _dtrack(required=True)
    if dt is None:
        return None
    sel = TriageRule(
        name="ignore",
        vulnerabilities=vulns,
        component=a.component,
        reason=reason,
        review_by=date.max,
        versions=_split(a.version),
        projects=_split(a.project),
        teams=_split(a.team),
    )
    errors: list[str] = []
    rows = select_rows(inv, dt, sel, errors)
    for e in errors:
        print(f"  error {e}", file=sys.stderr)
    if errors:
        return None
    if not rows:
        print("  nothing matched: no open finding fits that selection", file=sys.stderr)
    return rows


def _ignore(a: argparse.Namespace, inv: Inventory) -> int:
    from .bootstrap import BootstrapError, dt_admin_http
    from .triage import (
        ReviewFileError,
        apply_ignores,
        load_review,
        refresh_touched_metrics,
        rows_to_items,
    )

    if a.state == "EXPLOITABLE" and not a.response:
        print(
            "  error --state EXPLOITABLE records an accepted risk: add --response WILL_NOT_FIX or "
            "CAN_NOT_FIX (and --review-by)",
            file=sys.stderr,
        )
        return 2
    if a.review_by is not None and a.review_by <= date.today():
        print(f"  error --review-by {a.review_by} is not in the future", file=sys.stderr)
        return 2
    try:
        if _selected(a) or a.review is None:
            rows = _ignore_selection(a, inv)
            if rows is None:
                return 2
            items = rows_to_items(rows, "selection", review_by=a.review_by)
        else:
            items = load_review(a.review, review_by=a.review_by)
    except ReviewFileError as e:
        print(f"  error {e}", file=sys.stderr)
        return 2
    if not items:
        return 0
    for it in items:
        print(f"  {it.label}: {it.component} {it.version} {it.vuln_id} -> {a.state}")
        print(f"      comment: {it.comment}")
    if not a.apply:
        print(
            f"  dry run: {len(items)} finding(s) would be set to {a.state} and suppressed; add --apply"
        )
        return 0
    try:
        admin = dt_admin_http(
            env("DT_URL", "http://localhost:8180"), env("DT_ADMIN_PASSWORD", required=True)
        )
    except BootstrapError as e:
        print(f"  error {e}", file=sys.stderr)
        return 1
    written, skipped, kept, errors = apply_ignores(
        admin,
        items,
        a.state,
        a.justification,
        overwrite=a.overwrite,
        ledger=Path(a.data_dir) / "ignored.jsonl",
        response=a.response,
    )
    print(f"  {len(written)} written, {len(skipped)} already {a.state} and suppressed")
    errors += refresh_touched_metrics(admin, (it.project_uuid for it in written))
    for k in kept:
        print(
            f"  kept  {k.item.label}: {k.item.component} {k.item.vuln_id} "
            f"already triaged as {k.state}; --overwrite to replace it"
        )
    if written:
        print(f"  logged in {Path(a.data_dir) / 'ignored.jsonl'}; `vulnflow unignore` reverts")
    for msg in errors:
        print(f"  error {msg}", file=sys.stderr)
    return 1 if errors else 0


def _unignore(a: argparse.Namespace) -> int:
    from .bootstrap import BootstrapError, dt_admin_http
    from .triage import (
        ReviewFileError,
        apply_reverts,
        load_review,
        plan_reverts,
        refresh_touched_metrics,
    )

    ledger = Path(a.data_dir) / "ignored.jsonl"
    try:
        rows = load_review(a.review) if a.review else None
        todo = plan_reverts(ledger, rows, a.state)
    except ReviewFileError as e:
        print(f"  error {e}", file=sys.stderr)
        return 2
    if _selected(a):  # only these ledger entries (#189)
        import fnmatch

        vulns, versions = set(_split(a.vuln)), set(_split(a.version))
        projects, teams = _split(a.project), set(_split(a.team))
        todo = [
            it
            for it in todo
            if (not a.component or it.component.lower() == a.component.lower())
            and (not vulns or it.vuln_id in vulns)
            and (not projects or any(fnmatch.fnmatchcase(it.project, p) for p in projects))
            and (not teams or it.team in teams)
            and (not versions or it.version in versions)
        ]
    if not todo:
        print(
            f"  nothing to undo: no outstanding entries in {ledger}"
            + (
                ""
                if a.review
                else "; for findings ignored before the ledger existed, pass --from review.json"
            )
        )
        return 0
    for it in todo:
        back = it.previous_state + (" (suppressed)" if it.previous_suppressed else "")
        src = "ledger" if it.from_ledger else "review file, previous state unknown"
        print(f"  {it.label}: {it.component} {it.vuln_id}: {it.expected_state} -> {back} [{src}]")
    if not a.apply:
        print(
            f"  dry run: {len(todo)} finding(s) would be reverted, each only if it is still as "
            "vulnflow left it; add --apply"
        )
        return 0
    try:
        admin = dt_admin_http(
            env("DT_URL", "http://localhost:8180"), env("DT_ADMIN_PASSWORD", required=True)
        )
    except BootstrapError as e:
        print(f"  error {e}", file=sys.stderr)
        return 1
    reverted, skipped, errors = apply_reverts(admin, todo, ledger, forget_changed=a.forget_changed)
    errors += refresh_touched_metrics(admin, (it.project_uuid for it in reverted))
    print(f"  {len(reverted)} reverted, {len(skipped)} left alone")
    for it, why in skipped:
        print(f"  left  {it.label}: {it.component} {it.vuln_id}: {why}")
    for msg in errors:
        print(f"  error {msg}", file=sys.stderr)
    return 1 if errors else 0


def _agent_dt_url() -> str:
    url = env("VULNFLOW_AGENT_DT_URL") or env("DT_PUBLIC_API_URL") or env("DT_URL")
    if "localhost" in url or "127.0.0.1" in url:
        print(
            f"  warn  agents would upload to {url}, which only works on this server; set "
            "VULNFLOW_TS_HOST (./vulnflow.sh tailscale) or VULNFLOW_AGENT_DT_URL",
            file=sys.stderr,
        )
    return url


def _agent_bundle(a: argparse.Namespace, inv: Inventory) -> int:
    from .bootstrap import BootstrapError, agent_key, dt_admin_http
    from .machines import agent_config, agent_root_config, read_bundle_key, write_bundle

    machines = load_machines(a.machines, inv.teams)
    names = sorted(machines.hosts) if a.all else a.hosts
    unknown = [h for h in names if h not in machines.hosts]
    if not names or unknown:
        print(f"  error unknown or no hosts {unknown}; choose from {sorted(machines.hosts)}")
        return 2
    url = _agent_dt_url()
    out = Path(a.out)
    try:
        admin = dt_admin_http(
            env("DT_URL", "http://localhost:8180"), env("DT_ADMIN_PASSWORD", required=True)
        )
        for h in names:
            key, new = agent_key(admin, h, read_bundle_key(out, h), rotate=a.rotate)
            m = machines.hosts[h]
            root_cfg = agent_root_config(m, machines, inv, url)
            d = write_bundle(out, h, agent_config(m, machines, inv, url), key, root_cfg)
            extra = ", config-root.json" if root_cfg else ""
            print(
                f"  {'new ' if new else 'ok  '}  {d}/ (config.json{extra}, key{' (new)' if new else ''})"
            )
    except BootstrapError as e:
        print(f"  error {e}", file=sys.stderr)
        return 1
    return 0


def _agent_revoke(a: argparse.Namespace) -> int:
    from .bootstrap import BootstrapError, dt_admin_http, revoke_agent

    try:
        admin = dt_admin_http(
            env("DT_URL", "http://localhost:8180"), env("DT_ADMIN_PASSWORD", required=True)
        )
        for h in a.hosts:
            gone = revoke_agent(admin, h)
            print(f"  {'del ' if gone else 'none'}  team agent-{h}{'' if gone else ' (not found)'}")
    except BootstrapError as e:
        print(f"  error {e}", file=sys.stderr)
        return 1
    return 0


def _dt_acl(
    a: argparse.Namespace, inv: Inventory, admin: Http | None = None, *, strict: bool = False
) -> int:
    """`dt-acl`: portfolio access control (bootstrap.dt_acl_sync, machines.acl_wanted). Also
    run by agent-bundle, ci-key and dt-bootstrap: a recreated team loses its mappings. Errors
    fail; access control left off fails only `dt-acl` itself (strict), else it's a warning."""
    from .bootstrap import (
        DT_CI_TEAM_PREFIX,
        BootstrapError,
        dt_acl_sync,
        dt_admin_http,
        teams_with_prefix,
    )
    from .machines import acl_wanted

    try:
        if admin is None:
            admin = dt_admin_http(
                env("DT_URL", "http://localhost:8180"), env("DT_ADMIN_PASSWORD", required=True)
            )
        machines = load_machines(a.machines, inv.teams)
        res = dt_acl_sync(admin, acl_wanted(machines, teams_with_prefix(admin, DT_CI_TEAM_PREFIX)))
    except (BootstrapError, OSError) as e:
        print(f"  error access control: {e}", file=sys.stderr)
        return 1
    for team in res.bypass:
        print(f"  set   team {team}: PORTFOLIO_ACCESS_CONTROL_BYPASS")
    for line in res.mapped:
        print(f"  map   {line}")
    for team in res.missing_teams:
        print(f"  warn  no DT team {team} yet (agent-bundle / ci-key creates it)", file=sys.stderr)
    for err in res.errors:
        print(f"  error {err}", file=sys.stderr)
    ok = res.enabled in ("on", "turned on")
    print(f"  {'ok  ' if ok else 'warn'}  portfolio access control: {res.enabled}")
    return 1 if res.errors or (strict and not ok) else 0


OIDC_CALLBACKS = {
    # allauth 65.13.0 (openid_connect/urls.py, OPENID_CONNECT_URL_PREFIX "oidc") under
    # OpenCVE v3.1.0's `settings/` (opencve/urls.py); provider id tsidp (vulnflow.sh)
    "opencve": "/settings/oidc/tsidp/login/callback/",
    # webapp/vulnflow_web (CALLBACK)
    "vulnflow-web": "/auth/callback",
}


def _oidc_clients(env_file: str) -> int:
    """`oidc-clients`: the clients.json entries for stack-tsidp, and in .env the secrets they
    need, created when missing: OPENCVE_OIDC_SECRET (tsidp: CLIENT_SECRET_OPENCVE),
    VULNFLOW_WEB_OIDC_SECRET (tsidp: CLIENT_SECRET_VULNFLOW_WEB) and the start page's
    VULNFLOW_WEB_SESSION_KEY. Secrets are never printed. Dependency-Track is left out: its
    browser login needs a public client, which tsidp v0.0.21 doesn't have
    (tailscale/tsidp#174); DefectDojo 3.x open source has no SSO."""
    import secrets as _secrets

    from .bootstrap import set_env_values

    urls = {
        "opencve": env("OPENCVE_URL").rstrip("/"),
        "vulnflow-web": env("VULNFLOW_WEB_URL").rstrip("/"),
    }
    bad = {k: u for k, u in urls.items() if not u.startswith("https://")}
    if bad:
        print(
            f"  error the https:// tailnet URLs are needed (./vulnflow.sh tailscale writes them): {bad}",
            file=sys.stderr,
        )
        return 2
    if not env("VULNFLOW_OIDC_ISSUER"):
        print(
            "  warn  VULNFLOW_OIDC_ISSUER is empty: set it, then ./vulnflow.sh tailscale",
            file=sys.stderr,
        )
    for key in ("OPENCVE_OIDC_SECRET", "VULNFLOW_WEB_OIDC_SECRET", "VULNFLOW_WEB_SESSION_KEY"):
        if not env(key):
            set_env_values(env_file, {key: _secrets.token_hex(32)})
            print(f"  new   {key} written to {env_file}", file=sys.stderr)
    clients = [
        {
            "client_id": "opencve",
            "client_name": "OpenCVE (vulnflow)",
            "redirect_uris": [urls["opencve"] + OIDC_CALLBACKS["opencve"]],
            "token_endpoint_auth_method": "client_secret_basic",
        },
        {
            "client_id": "vulnflow-web",
            "client_name": "vulnflow start page",
            "redirect_uris": [urls["vulnflow-web"] + OIDC_CALLBACKS["vulnflow-web"]],
            "token_endpoint_auth_method": "client_secret_basic",
        },
    ]
    print(
        "  In stack-tsidp: these entries in clients.json, and in its .env on the tsidp host\n"
        "  CLIENT_SECRET_OPENCVE=<OPENCVE_OIDC_SECRET from this .env>\n"
        "  CLIENT_SECRET_VULNFLOW_WEB=<VULNFLOW_WEB_OIDC_SECRET from this .env>",
        file=sys.stderr,
    )
    print(json.dumps(clients, indent=2))
    return 0


def _ci_key(a: argparse.Namespace) -> int:
    """`ci-key`: a DT team ci-<name> per CI pipeline; the key goes to <out>/<name>/key."""
    from .bootstrap import BootstrapError, ci_key, dt_admin_http

    url = _agent_dt_url()
    out = Path(a.out)
    try:
        admin = dt_admin_http(
            env("DT_URL", "http://localhost:8180"), env("DT_ADMIN_PASSWORD", required=True)
        )
        for name in a.names:
            f = out / name / "key"
            old = f.read_text(encoding="utf-8").strip() if f.is_file() else ""
            key, new = ci_key(admin, name, old, rotate=a.rotate)
            f.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            f.parent.chmod(0o700)
            f.touch(mode=0o600, exist_ok=True)
            f.chmod(0o600)
            f.write_text(key + "\n", encoding="utf-8")
            print(f"  {'new ' if new else 'ok  '}  team ci-{name}: key in {f}{' (new)' if new else ''}")
    except BootstrapError as e:
        print(f"  error {e}", file=sys.stderr)
        return 1
    print(f"  CI settings: secret DT_API_KEY = the key file's content, variable DT_URL = {url}")
    return _dt_acl(a, a.inv, admin)


def _ci_revoke(a: argparse.Namespace) -> int:
    from .bootstrap import BootstrapError, dt_admin_http, revoke_ci

    try:
        admin = dt_admin_http(
            env("DT_URL", "http://localhost:8180"), env("DT_ADMIN_PASSWORD", required=True)
        )
        for name in a.names:
            gone = revoke_ci(admin, name)
            print(f"  {'del ' if gone else 'none'}  team ci-{name}{'' if gone else ' (not found)'}")
    except BootstrapError as e:
        print(f"  error {e}", file=sys.stderr)
        return 1
    return 0


def _machines(a: argparse.Namespace, inv: Inventory) -> int:
    from .machines import agent_hash, agent_notes, last_pushes, report

    machines = load_machines(a.machines, inv.teams)
    if not machines.hosts:
        print(f"  no hosts: copy machines.example.toml to {a.machines}")
        return 0
    dt = _dtrack()
    want = agent_hash()
    agents = agent_notes(dt, machines, want) if dt and want else None
    stale = report(machines, last_pushes(dt) if dt else None, stale_days=a.stale_days, agents=agents)
    return 1 if stale else 0


def _tui(a: argparse.Namespace, inv: Inventory) -> int:
    """`tui`: findings, alerts, hosts and updates in the terminal; marks findings like
    `ignore` when DT_ADMIN_PASSWORD is set (see vulnflow/tui.py)."""
    from . import tui
    from .bootstrap import dt_admin_http
    from .compliance import client_projects
    from .holdback import FILE as HELD_FILE
    from .holdback import HeldRecord
    from .machines import last_pushes
    from .upstreams import check
    from .upstreams import report as updates_report

    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("  error tui needs a terminal", file=sys.stderr)
        return 2
    dt_url = env("DT_URL", "http://localhost:8180")
    dt = DependencyTrack(dt_url, env("DT_API_KEY", required=True))
    kev = _kev_index(Path(a.data_dir))
    machines = load_machines(a.machines, inv.teams)

    from .ranking import VECTOR_FILE, VectorCache

    vectors = VectorCache(dt, Path(a.data_dir) / VECTOR_FILE)

    def findings() -> tuple[list[tui.FindingRow], list[str]]:
        errors: list[str] = []
        return tui.load_findings(inv, dt, kev, errors, vectors, machines), errors

    def hosts(width: int) -> list[str]:
        try:
            pushes: dict[str, float] | None = last_pushes(dt)
        except Exception:
            pushes = None
        return tui.host_lines(machines, pushes, width, time.time())

    def updates() -> list[str]:
        return updates_report(check(Path("."), Path(a.env_file))).splitlines()

    # the Fix line of a Debian finding: the tracker file, refreshed (~90 MB) at most once a
    # day like everywhere else, on the first Debian finding looked at; a failed download
    # falls back to the old file (the line says how old)
    from .debian import DebianTracker

    tracker = DebianTracker(Path(a.data_dir))
    held = HeldRecord.load(Path(a.data_dir) / HELD_FILE)
    from . import pqcfile

    def fixes(rows: list[tui.FindingRow], width: int) -> list[str]:
        from .fixes import FixLookup, group_fixes, text_lines

        return text_lines(group_fixes(rows, FixLookup(dt, tracker), lambda r: r.kev))

    write = None
    if env("DT_ADMIN_PASSWORD"):
        write = tui.make_writer(
            lambda: dt_admin_http(dt_url, env("DT_ADMIN_PASSWORD")),
            Path(a.data_dir) / "ignored.jsonl",
        )
    tui.run(
        tui.App(
            tui.Sources(
                findings=findings,
                alerts=lambda: tui.read_alerts(a.alerts),
                hosts=hosts,
                updates=updates,
                details=lambda r: tui.finding_details(
                    r, dt, fix=lambda x: tui.fix_lines(x, dt, tracker)
                ),
                write=write,
                opencve_url=env("OPENCVE_URL"),
                fixes=fixes,
                clients=client_projects(machines),
                held=lambda r: held.reason(r.component_uuid, r.vuln_id, r.kev),
                pqc=lambda width: tui.pqc_lines(*pqcfile.read(Path(a.data_dir) / pqcfile.FILE), width),
            )
        )
    )
    return 0


def _vex(a: argparse.Namespace, inv: Inventory, data_dir: Path) -> int:
    """`vex export|import` (vulnflow/vex.py)."""
    from . import vex

    if a.vex_cmd == "export":
        if a.team and a.team not in inv.teams:
            print(f"  error unknown team {a.team!r}; choose from {sorted(inv.teams)}", file=sys.stderr)
            return 2
        dt = _dtrack(required=True)
        if dt is None:  # unreachable: required=True exits first
            return 2
        found = vex.find_projects(inv, dt, a.project, a.team or "")
        if not found:
            print(f"  error no active project {a.project or ''!r}", file=sys.stderr)
            return 2
        if len(found) > 1 and a.out is None:
            names = ", ".join(project_label(p.name, p.version) for _, p in found[:5])
            print(f"  error {len(found)} projects ({names}, ...): use --out DIR", file=sys.stderr)
            return 2
        stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        failed = 0
        for _, p in found:
            try:
                doc = vex.export_project(dt, p, stamp)
            except Exception as e:
                print(f"  error {project_label(p.name, p.version)}: {e}", file=sys.stderr)
                failed += 1
                continue
            text = json.dumps(doc, indent=2) + "\n"
            if a.out is None:
                sys.stdout.write(text)
                continue
            a.out.mkdir(parents=True, exist_ok=True)
            target = a.out / vex.export_file_name(p)
            target.write_text(text, encoding="utf-8")
            print(f"  wrote {target}: {len(doc['vulnerabilities'])} decision(s)", file=sys.stderr)
        return 1 if failed else 0

    try:
        vdoc = vex.parse(a.file.read_bytes())
    except (OSError, vex.VexError) as e:
        print(f"  error {a.file}: {e}", file=sys.stderr)
        return 2
    maint = _maintenance_dt()
    if maint is None:
        print(
            "  error DT_MAINTENANCE_API_KEY not set; ./vulnflow.sh dt-bootstrap creates team "
            "vulnflow-maintenance and its key",
            file=sys.stderr,
        )
        return 2
    found = vex.find_projects(inv, maint, a.project)
    if len(found) != 1:
        names = ", ".join(project_label(p.name, p.version) for _, p in found[:5])
        why = f"{len(found)} projects match ({names}); add @VERSION" if found else "no active project"
        print(f"  error {a.project!r}: {why}", file=sys.stderr)
        return 2
    team, p = found[0]
    rep = vex.import_vex(
        maint, team, p, vdoc, a.file.name, apply=a.apply, ledger=data_dir / "ignored.jsonl"
    )
    for line in rep.written:
        print(f"  {'write' if a.apply else 'would'}  {line}")
    for line in rep.refused:
        print(f"  skip  {line}")
    for err in rep.errors:
        print(f"  error {err}", file=sys.stderr)
    print(
        f"  {len(rep.written)} finding(s) {'written' if a.apply else 'to write'}, {rep.already} "
        f"already done, {rep.kept} triaged by somebody else, {len(rep.refused)} statement(s) "
        f"not imported, {rep.unmatched} matched no open finding"
        + ("" if a.apply else "; dry run, add --apply"),
        file=sys.stderr,
    )
    if rep.written and a.apply:
        from .triage import refresh_touched_metrics

        for err in refresh_touched_metrics(maint.http, [p.uuid]):
            print(f"  warn  metrics: {err}", file=sys.stderr)
    return 1 if rep.errors else 0


def _fix_paths(dt: DependencyTrack) -> Callable[[Any], list[str]]:
    """For a fix: the files on disk of its components (dependency fixes only), as `where`."""
    from .where import paths_of

    def paths(g: Any) -> list[str]:
        if g.kind != "dependency":
            return []
        out: list[str] = []
        for uuid in sorted({r.component_uuid for r in g.rows if r.component_uuid}):
            try:
                out += [p for p in paths_of(dt.component_properties(uuid)) if p not in out]
            except Exception as e:  # a missing path must not stop the list
                logging.getLogger(__name__).warning("paths of component %s: %s", uuid, e)
        return out

    return paths


DT_WAIT = 300  # seconds a looped round waits for Dependency-Track


def _wait_for_dt(dt: DependencyTrack, limit: float = DT_WAIT) -> bool:
    """After a reboot every container starts at once and the API server needs a while before
    it answers; a round that starts then loses its first steps (prune, 2027-01-01). Wait
    until GET /api/version answers; after `limit` the round runs anyway and reports it."""
    end = time.monotonic() + limit
    while True:
        try:
            if dt.http.get("api/version", expect_ok=False).status < 500:
                return True
        except OSError:  # refused or reset: not listening yet
            pass
        if time.monotonic() >= end:
            return False
        time.sleep(5)


def _fixes(a: argparse.Namespace, inv: Inventory) -> int:
    """`fixes`: open findings grouped by what to change (vulnflow/fixes.py), then the
    images to slim: packages their containers never loaded (#225, the last dt2dojo round's
    held-back.json)."""
    from datetime import date

    from .debian import DebianTracker
    from .findrows import load_findings
    from .fixes import FixLookup, group_fixes, text_lines
    from .holdback import FILE as HELD_FILE
    from .holdback import HeldRecord, slim_lines, slimming
    from .ranking import VECTOR_FILE, VectorCache

    if a.team and a.team not in inv.teams:
        print(f"  error unknown team {a.team!r}; choose from {sorted(inv.teams)}", file=sys.stderr)
        return 2
    dt = _dtrack(required=True)
    if dt is None:  # unreachable: required=True exits first
        return 2
    errors: list[str] = []
    kev = _kev_index(Path(a.data_dir))
    vectors = VectorCache(dt, Path(a.data_dir) / VECTOR_FILE)
    rows = load_findings(inv, dt, kev, errors, vectors, load_machines(a.machines, inv.teams))
    rows = [r for r in rows if not a.team or r.team == a.team]
    lookup = FixLookup(dt, DebianTracker(Path(a.data_dir)), OSV() if a.osv else None)
    fx = group_fixes(rows, lookup, lambda r: r.kev)
    fx.errors[:0] = errors
    held = HeldRecord.load(Path(a.data_dir) / HELD_FILE)
    slim = slimming(held.images, date.today()).for_team(a.team or "")
    if a.json:
        out = fx.to_json()
        out["fixes"] = out["fixes"][: a.top] if a.top else out["fixes"]
        out["slimming"] = [i.to_json() for i in slim.images]
        print(json.dumps(out, indent=2))
    else:
        for line in text_lines(fx, a.top, _fix_paths(dt) if a.paths else None):
            print(line)
        for line in slim_lines(slim, a.top):
            print(line)
        if held.problem:
            print(f"  warning {held.problem}", file=sys.stderr)
    return 1 if fx.errors else 0


def _fix_sections(
    a: argparse.Namespace, dt: DependencyTrack, current: dict, kev: dict, weekly: bool
) -> tuple[list, Any]:
    """The report's Needs action section (and the weekly's full Fixes list), with the
    grouped fixes for the rest of the report (None when they could not be built). The
    Debian tracker is refreshed like everywhere else (at most once a day, falling back to
    the old copy), and a failure is an error line, not a missing report."""
    from . import report as rp
    from .debian import DebianTracker
    from .fixes import FixLookup, group_fixes

    tracker = DebianTracker(Path(a.data_dir))

    def is_kev(f: Any) -> bool:
        return rp.is_kev(f, kev)

    try:
        fx = group_fixes(current.values(), FixLookup(dt, tracker), is_kev)
    except Exception as e:  # a report must still go out
        return [rp.error_section("Needs action", str(e))], None
    sections = [rp.needs_action_section(fx, is_kev, tracker.age_days)]
    if weekly:
        sections.append(rp.fixes_section(fx, tracker.age_days))
    return sections, fx


def _clients_section(a: argparse.Namespace, dt: DependencyTrack, machines: Machines, hidden: int) -> Any:
    """The weekly report's patch compliance of the clients (#213)."""
    from . import report as rp
    from .compliance import apple_releases, client_status

    errors: list[str] = []
    try:
        apple = apple_releases(Path(a.data_dir))
        statuses = client_status(dt, machines, apple, errors)
    except Exception as e:  # a report must still go out
        return rp.error_section("Clients", str(e))
    if errors:
        return rp.error_section("Clients", "; ".join(errors)[:500])
    return rp.clients_section(statuses, apple, hidden)


def _pqc_section(inv: Inventory, dt: DependencyTrack) -> Any:
    """The weekly report's post-quantum readiness of the crypto libraries (#226)."""
    from . import report as rp
    from .pqc import readiness

    try:
        seen, errors = readiness(inv, dt)
    except Exception as e:  # a report must still go out
        return rp.error_section("Post-quantum readiness", str(e))
    if errors:  # a partial count would look like progress
        return rp.error_section("Post-quantum readiness", "; ".join(errors)[:500])
    return rp.pqc_section(seen)


def _context_sections(inv: Inventory, a: argparse.Namespace, dt: DependencyTrack, current: dict) -> list:
    """The weekly report's accepted risks and projects without context. Lists the projects
    only (apply=False), so the glue's read-only key is enough."""
    from datetime import date

    from . import report as rp
    from .context import apply_context

    cx = apply_context(inv, load_machines(a.machines, inv.teams), dt, apply=False)
    if cx.errors:
        return [rp.error_section("Asset context", "; ".join(cx.errors)[:500])]
    return [
        rp.accepted_risks_section(cx.flagged, current, date.today()),
        rp.vendor_section(cx.vendors, current, time.time()),
        rp.unknown_context_section(cx.unknown),
    ]


def _report(a: argparse.Namespace, inv: Inventory) -> int:
    """`report daily|weekly`: the digest vulnflow.sh mails (see vulnflow/report.py)."""
    from . import report as rp
    from .compliance import client_projects, is_hidden
    from .holdback import FILE as HELD_FILE
    from .holdback import HeldRecord
    from .holdback import counts as reason_counts
    from .machines import last_pushes
    from .upstreams import check
    from .where import paths_of

    if a.mime and not a.to:
        print("report --mime needs --to", file=sys.stderr)
        return 2
    if a.kind == "pqc":
        return _pqc_report(a, inv)
    weekly = a.kind == "weekly"
    state_file = Path(a.data_dir) / "report-state.json"
    state = rp.load_state(state_file)
    mine: dict = dict(state.get(a.kind) or {})
    changed: dict[str, Any] = {}  # other entries this run sets (saved with `mine`)
    sections: list[rp.Section] = []

    try:
        sections.append(rp.updates_section(check(Path("."), Path(a.env_file)), everything=weekly))
    except Exception as e:  # a report must still go out
        sections.append(rp.error_section("Upstream updates", f"check failed: {e}"))

    if a.alerts is not None:
        try:
            text = a.alerts.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            sections.append(rp.error_section("OpenCVE alerts", f"cannot read {a.alerts}: {e}"))
        else:
            sec, newest = rp.alerts_section(text.splitlines(), str(mine.get("alerts_since", "")))
            if "alerts_since" not in mine:
                sec = rp.Section(
                    sec.title, [rp.Para("First report: alerts are listed from the next one.")]
                )
            sections.append(sec)
            mine["alerts_since"] = newest

    if a.kev_log is not None:
        # kev-watch's log of the new KEV entries it posted to chat; a missing file is no
        # entries yet (kev-watch writes it on its first post)
        try:
            text = a.kev_log.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            text = ""
        except OSError as e:
            sections.append(rp.error_section("New in KEV", f"cannot read {a.kev_log}: {e}"))
            text = None
        if text is not None:
            sec, newest = rp.kev_section(text.splitlines(), str(mine.get("kev_since", "")))
            if "kev_since" not in mine:
                sec = rp.Section(sec.title, [rp.Para("First report: listed from the next one.")])
            sections.append(sec)
            mine["kev_since"] = newest

    machines = load_machines(a.machines, inv.teams)
    clients = client_projects(machines)
    hidden: set[str] = set()  # clients' findings that are neither KEV nor P1 (#213)
    dt = None
    if env("DT_API_KEY"):
        dt = DependencyTrack(env("DT_URL", "http://localhost:8180"), env("DT_API_KEY"))
    else:
        sections.append(rp.error_section("Dependency-Track findings", "DT_API_KEY not set"))
    if dt is not None:
        from .ranking import VECTOR_FILE, VectorCache

        errors: list[str] = []
        kev = _kev_index(Path(a.data_dir))
        vectors = VectorCache(dt, Path(a.data_dir) / VECTOR_FILE)
        current = rp.collect_findings(inv, dt, errors, kev, vectors, machines)
        hidden = {
            k for k, f in current.items() if is_hidden(f.project, f.tier, rp.is_kev(f, kev), clients)
        }
        # held back by the last dt2dojo round (#225): left out like the clients' ones
        held_rec = HeldRecord.load(Path(a.data_dir) / HELD_FILE)
        held = {
            k: why
            for k, f in current.items()
            if k not in hidden
            and (why := held_rec.reason(f.component_uuid, f.vuln_id, rp.is_kev(f, kev)))
        }
        hidden |= held.keys()
        shown = {k: f for k, f in current.items() if k not in hidden}
        if errors:  # a partial list would report everything it missed as resolved
            sections.append(rp.error_section("Dependency-Track findings", "; ".join(errors)[:500]))
        else:

            def on_disk(component_uuid: str) -> list[str]:
                try:
                    return paths_of(dt.component_properties(component_uuid)) if dt else []
                except Exception:  # a missing path must not stop the report
                    return []

            from .fixes import NO_FIX

            fix_secs, fx = _fix_sections(a, dt, shown, kev, weekly)
            sections += fix_secs
            sections.append(
                rp.findings_section(
                    mine.get("findings"),
                    current,
                    kev,
                    weekly=weekly,
                    links=rp.Links(env("DD_SITE_URL"), _dt_ui_url()),
                    paths=on_disk,
                    quiet={f.key for f in fx.waiting.get(NO_FIX, [])} if fx else (),
                    hidden=hidden,
                    held=reason_counts(held.values()),
                )
            )
            # without the hidden ones: a client finding that turns P1 or KEV is then new
            mine["findings"] = {k: f.to_json() for k, f in shown.items()}
            # patch speed (#209): first-seen dates in both kinds' runs, the table weekly
            if fx is not None:
                cadence = changed["cadence"] = rp.update_cadence(
                    state.get("cadence"), fx, shown, kev, date.today()
                )
                if weekly:
                    sections.append(rp.cadence_section(cadence, fx, shown, date.today()))
            if weekly:
                sections += _context_sections(inv, a, dt, current)

    if machines.triage_rules or env_flag("VULNFLOW_DEBIAN_ACCEPT", False):
        expired = sorted(n for n, r in machines.triage_rules.items() if r.review_by < date.today())
        try:
            text = (Path(a.data_dir) / "ignored.jsonl").read_text(encoding="utf-8")
        except FileNotFoundError:
            text = ""
        sec, newest = rp.rule_closures_section(
            text.splitlines(), str(mine.get("rules_since", "")), expired
        )
        if "rules_since" not in mine:
            sec = rp.Section(
                sec.title, [rp.Para("First report: listed from the next one.")], sec.notable
            )
            if expired:
                sec.blocks = rp.rule_closures_section([], "", expired)[0].blocks
        sections.append(sec)
        mine["rules_since"] = newest
    slim = HeldRecord.load(Path(a.data_dir) / HELD_FILE)  # #225 phase 3, daily to start
    if slim.images:
        sections.append(rp.slimming_section(slim.images, date.today()))
    if machines.hosts and dt is not None:
        try:
            sections.append(rp.machines_section(machines, last_pushes(dt), a.stale_days))
        except Exception as e:
            sections.append(rp.error_section("Hosts", f"Dependency-Track: {e}"))
    if weekly and clients and dt is not None:
        sections.append(_clients_section(a, dt, machines, len(hidden)))
    if weekly and dt is not None:
        sections.append(_pqc_section(inv, dt))

    if not a.no_save:
        rp.update_state(state_file, {**changed, a.kind: mine})
    return _emit_report(a, sections)


def _emit_report(a: argparse.Namespace, sections: list) -> int:
    """Print the report: a whole mail with --mime, Markdown otherwise; nothing with
    --quiet when no section needs action. Exit 1 when a section is an error."""
    from . import report as rp

    if a.quiet and not any(s.notable for s in sections):
        return 0
    if a.mime:
        import socket

        host = socket.gethostname().split(".")[0]
        sys.stdout.write(rp.mime_message(a.kind, sections, a.to, host).as_string())
    else:
        print(rp.render_markdown(a.kind, sections), end="")
    return 1 if any(s.error for s in sections) else 0


def _pqc_report(a: argparse.Namespace, inv: Inventory) -> int:
    """`report pqc`: the post-quantum readiness section in full, for whoever owns the PQC
    migration (#226; ./vulnflow.sh mails it to VULNFLOW_PQC_REPORT_TO). Compared with the
    last PQC report in data/report-state.json; a failed run records nothing."""
    from datetime import date

    from . import report as rp
    from .machines import agent_project
    from .opencbom import dependency_crypto
    from .pqc import code_crypto, device_crypto, host_crypto, readiness, weigh

    title = "Post-quantum readiness"
    if not env("DT_API_KEY"):
        return _emit_report(a, [rp.error_section(title, "DT_API_KEY not set")])
    dt = DependencyTrack(env("DT_URL", "http://localhost:8180"), env("DT_API_KEY"))
    state_file = Path(a.data_dir) / "report-state.json"
    state = rp.load_state(state_file)
    previous = state.get("pqc") if isinstance(state.get("pqc"), dict) else None
    hosts: list[Any] = []
    code: list[Any] = []
    deps = None
    machines = load_machines(a.machines, inv.teams)
    try:
        cache: dict[str, list[dict[str, Any]]] = {}
        seen, errors = readiness(inv, dt, cache=cache)
        if not errors:
            trusted = agent_project(machines)
            hosts, errors = host_crypto(inv, dt, trusted, cache=cache)
        if not errors:
            code, errors = code_crypto(inv, dt, cache=cache)
        if env_flag("VULNFLOW_OPENCBOM", False) and not errors:
            deps, errors = dependency_crypto(inv, dt, Path(a.data_dir), machines, cache=cache)
    except Exception as e:  # a report must still go out
        seen, errors = [], [str(e)]
    if errors:  # a partial count would look like progress
        return _emit_report(a, [rp.error_section(title, "; ".join(errors)[:500])])
    devices = device_crypto(machines.devices)
    weigh(machines, hosts, code, devices)
    sections = [
        rp.pqc_section(seen, full=True, previous=previous),
        rp.pqc_hosts_section(hosts, previous),
        rp.pqc_code_section(code, previous),
        *([rp.pqc_dependencies_section(deps)] if deps is not None else []),
        rp.pqc_devices_section(devices, previous),
    ]
    if not a.no_save:
        state_now = rp.pqc_state(seen, date.today(), hosts, code, devices)
        rp.update_state(state_file, {"pqc": state_now})
    return _emit_report(a, sections)


def build_parser() -> argparse.ArgumentParser:
    """The CLI's parser; also walked by `completion` (completion.py)."""
    ap = argparse.ArgumentParser(prog="vulnflow", description=__doc__)
    ap.add_argument("--env-file", default=".env")
    ap.add_argument("--inventory", default="inventory/inventory.toml")
    ap.add_argument(
        "--machines",
        default=None,
        help="own hosts (not in git); default $VULNFLOW_MACHINES or machines.toml",
    )
    ap.add_argument("--data-dir", default="data")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("sync", help="push inventory to OpenCVE/DefectDojo, report DT coverage")
    s.add_argument("--dry-run", action="store_true")
    s.add_argument(
        "--create-projects",
        action="store_true",
        help="try to create missing OpenCVE projects via API (verify endpoint first)",
    )

    d = sub.add_parser("dt2dojo", help="copy Dependency-Track findings into DefectDojo")
    d.add_argument("--dry-run", action="store_true")
    d.add_argument(
        "--no-prune",
        action="store_true",
        help="skip `prune` at the start of each round (it runs when DT_MAINTENANCE_API_KEY is set)",
    )
    d.add_argument(
        "--no-fixes-file",
        action="store_true",
        help="skip writing data/fixes.json for the start page's fixes view (#216)",
    )
    d.add_argument(
        "--no-pqc-file",
        action="store_true",
        help="skip writing data/pqc.json (every 6 hours) for the post-quantum views (#226)",
    )
    d.add_argument(
        "--no-kev-watch",
        action="store_true",
        help="skip `kev-watch` at the end of each round (new KEV entries to chat)",
    )
    d.add_argument(
        "--no-finding-watch",
        action="store_true",
        help="skip `finding-watch` in each round (new P1/P2 findings to chat, P1 on critical "
        "assets to paging)",
    )
    nl = sub.add_parser(
        "newsletter",
        help="per-team OSINT newsletter from [news.*] feeds and vulnflow's data: weekly, daily "
        "(urgent only) or alert <CVE|GHSA|keyword> (now, to the teams it concerns)",
    )
    nl.add_argument("mode", choices=("weekly", "daily", "alert"))
    nl.add_argument("ident", nargs="?", default="", help="alert: a CVE, GHSA id or keyword")
    nl.add_argument("--team", action="append", default=[], help="only (alert: also) this team")
    nl.add_argument("--dry-run", action="store_true", help="print; mark nothing as sent")
    nl.add_argument("--alerts", type=Path, default=None, metavar="FILE", help="alerts.jsonl")
    nl.add_argument("--kev-log", type=Path, default=None, metavar="FILE", help="kev-new.jsonl")
    nl.add_argument(
        "--mail-dir",
        type=Path,
        default=None,
        metavar="DIR",
        help="write one .eml per recipient here (vulnflow.sh sends them); else print Markdown",
    )
    pz = sub.add_parser(
        "priorities",
        help="open Dependency-Track findings ranked P1-P4 by threat and asset context "
        "(docs/exposure.md), with the reasons",
    )
    pz.add_argument("--team", help="only this team")
    pz.add_argument(
        "--tier",
        type=int,
        default=2,
        choices=(1, 2, 3, 4),
        help="up to this tier (2: what needs action)",
    )
    pz.add_argument(
        "--all",
        action="store_true",
        help="every tier, P1-P4 (same as --tier 4), and clients' findings that are neither KEV nor P1",
    )
    pz.add_argument("--json", action="store_true")
    sub.add_parser(
        "schema",
        help="print the JSON Schema of machines.toml (schemas/machines.schema.json) for editor "
        "completion with a TOML language server such as taplo",
    )
    cx = sub.add_parser(
        "context",
        help="exposure/criticality tags from machines.toml on the Dependency-Track projects "
        "(dt2dojo does this every round); dry run unless --apply",
    )
    cx.add_argument("--apply", action="store_true", help="write the tags (DT_MAINTENANCE_API_KEY)")
    cx.add_argument("--unknown", action="store_true", help="also list projects without context")
    cx.add_argument(
        "--toml",
        action="store_true",
        help="print machines.toml entries for the projects without context (names filled in, "
        "values empty) and nothing else",
    )
    kw = sub.add_parser(
        "kev-watch",
        help="post new KEV entries (CISA; VulnCheck with a token) to chat with the findings and teams "
        "they hit "
        "(dt2dojo runs this every round; the first run only records the catalog)",
    )
    kw.add_argument("--dry-run", action="store_true", help="show what is new; post and record nothing")
    fw = sub.add_parser(
        "finding-watch",
        help="post new P1/P2 Dependency-Track findings to chat and page P1 on critical assets "
        "(dt2dojo does this every round; the first run only records what is open)",
    )
    fw.add_argument("--dry-run", action="store_true", help="show what is new; post and record nothing")
    d.add_argument(
        "--no-github-sboms",
        action="store_true",
        help="skip `github-sboms` in each round (SBOMs from the [github.*] releases)",
    )
    gs = sub.add_parser(
        "github-sboms",
        help="upload the CycloneDX SBOM of each [github.*] repository's newest release "
        "(machines.toml) to Dependency-Track; dt2dojo runs this every round",
    )
    gs.add_argument("--dry-run", action="store_true", help="download and check, upload nothing")
    gs.add_argument("--force", action="store_true", help="upload even if done today")
    d.add_argument(
        "--no-device-sboms",
        action="store_true",
        help="skip `device-sboms` in each round (the device list, devices.csv)",
    )
    ds = sub.add_parser(
        "device-sboms",
        help="upload each device of the device list ($VULNFLOW_DEVICES, devices.csv) as a "
        "one-component SBOM net:<name> with its CPE; dt2dojo runs this every round",
    )
    ds.add_argument("--dry-run", action="store_true", help="check the list, upload nothing")
    ds.add_argument("--force", action="store_true", help="upload even if done today")
    pr = sub.add_parser(
        "prune",
        help="carry Not Affected/False Positive decisions to new project versions, deactivate "
        "versions no longer uploaded and close them in DefectDojo; dry run unless --apply "
        "(dt2dojo runs this every round)",
    )
    pr.add_argument("--apply", action="store_true", help="write to Dependency-Track / DefectDojo")
    pr.add_argument(
        "--superseded-days",
        type=float,
        default=2,
        help="deactivate a version not uploaded for this long once a newer one exists (2)",
    )
    pr.add_argument(
        "--gone-days",
        type=float,
        default=7,
        help="deactivate the newest version too when nothing uploaded it for this long (7)",
    )
    d.add_argument(
        "--loop",
        type=int,
        default=0,
        metavar="SECONDS",
        help="repeat every N seconds (for running as a service)",
    )

    wb = sub.add_parser("web", help="serve the start page (links to the services)")
    wb.add_argument("--host", default="0.0.0.0")  # noqa: S104 - runs in a container
    wb.add_argument("--port", type=int, default=None)

    sv = sub.add_parser("serve", help="run the OpenCVE webhook receiver")
    sv.add_argument("--host", default="0.0.0.0")  # noqa: S104 - runs in a container
    sv.add_argument("--port", type=int, default=None)

    e = sub.add_parser("enrich", help="show KEV/EPSS/sightings + tier for CVE IDs")
    e.add_argument("cves", nargs="+")
    e.add_argument("--cvss", type=float, default=None)
    e.add_argument("--json", action="store_true")

    pt = sub.add_parser(
        "patches", help="open Dependency-Track findings whose vulnerability has a patched release"
    )
    pt.add_argument("--team", default=None, help="only this team (default: all)")
    pt.add_argument("--json", action="store_true")
    pt.add_argument(
        "--osv",
        action="store_true",
        help="also ask osv.dev (sends package URLs of findings DT has no fix for to api.osv.dev)",
    )

    fx = sub.add_parser(
        "fixes",
        help="open Dependency-Track findings grouped by what to change (a package, an image, a "
        "dependency) and what that closes; the rest counted as waiting (#208)",
    )
    fx.add_argument("--team", default=None, help="only this team (default: all)")
    fx.add_argument("--top", type=int, default=0, metavar="N", help="list only the first N fixes")
    fx.add_argument("--json", action="store_true")
    fx.add_argument(
        "--paths", action="store_true", help="where each dependency fix is on disk (as `where`)"
    )
    fx.add_argument(
        "--osv",
        action="store_true",
        help="also ask osv.dev (sends package URLs of findings DT has no fix for to api.osv.dev)",
    )

    pq = sub.add_parser(
        "pqc",
        help="post-quantum readiness: projects whose OpenSSL, OpenSSH or Go (stdlib) offers a "
        "PQ hybrid key exchange by default, from the SBOMs in Dependency-Track (#226)",
    )
    pq.add_argument("--team", default=None, help="only this team (default: all)")
    pq.add_argument(
        "--all",
        action="store_true",
        help="list every project, not only those not yet ready, "
        "and every dependency with crypto, not only the first 20 per team",
    )
    pq.add_argument("--json", action="store_true")

    db = sub.add_parser(
        "debian",
        help="what the Debian security tracker says (urgency, status, fixed version) about "
        "open findings on Debian components",
    )
    db.add_argument("--team", default=None, help="only this team (default: all)")
    db.add_argument("--json", action="store_true")
    db.add_argument("--release", default=None, help="codename (default: from each purl's distro=)")
    db.add_argument(
        "--ignorable",
        action="store_true",
        help="only entries Debian rates unimportant or end-of-life",
    )
    db.add_argument(
        "--action",
        choices=("update", "fixed", "no-fix", "unknown"),
        default=None,
        help="only update (a newer package fixes it), fixed (already fixed in the installed "
        "version: backport, candidates for `ignore`), no-fix or unknown",
    )

    vd = sub.add_parser(
        "vendor",
        help="what Ubuntu / Red Hat say about open findings on their packages (asks "
        "ubuntu.com / access.redhat.com per CVE id; needs --ubuntu and/or --redhat)",
    )
    vd.add_argument("--ubuntu", action="store_true", help="ask ubuntu.com about Ubuntu packages")
    vd.add_argument("--redhat", action="store_true", help="ask access.redhat.com about RPMs")
    vd.add_argument("--team", default=None, help="only this team (default: all)")
    vd.add_argument("--json", action="store_true")
    vd.add_argument(
        "--action",
        choices=("update", "fixed", "not-affected", "wontfix", "no-fix", "unknown"),
        default=None,
        help="only this verdict: update (a newer package fixes it), fixed (already fixed in "
        "the installed version), not-affected, wontfix (vendor will not fix it), no-fix, unknown",
    )

    dp = sub.add_parser(
        "disputed",
        help="open findings NVD marks disputed, rejected or unsupported-when-assigned, or that "
        "match only because NVD lists every version (downloads NVD's yearly feeds for the "
        "years of your CVE ids, cached)",
    )
    dp.add_argument("--team", default=None, help="only this team (default: all)")
    dp.add_argument("--json", action="store_true")
    dp.add_argument(
        "--no-nvd",
        action="store_true",
        help="do not download NVD feeds; only the old ** DISPUTED ** description prefix is checked",
    )
    dp.add_argument(
        "--any-version-years",
        type=float,
        default=2,
        metavar="YEARS",
        help="flag ANY-VERSION: NVD lists the product for every version (no range) and the CVE "
        "is older than this (default 2; 0 = off)",
    )

    wh = sub.add_parser(
        "where",
        help="where a component is on disk: the file paths syft recorded, per project "
        "(e.g. which binaries carry `stdlib go1.23.3`)",
    )
    wh.add_argument("name", help="component name as in Dependency-Track (case-insensitive)")
    wh.add_argument("--version", default=None, help="only this exact version")
    wh.add_argument("--project", default=None, help="only projects whose name contains this")
    wh.add_argument("--team", default=None, help="only this team (default: all)")
    wh.add_argument("--json", action="store_true")

    tr = sub.add_parser(
        "triage-rules",
        help="apply machines.toml's [triage.*] decisions to matching open findings; runs in every "
        "dt2dojo round; dry run unless --apply",
    )
    tr.add_argument("--apply", action="store_true", help="write (DT_MAINTENANCE_API_KEY)")

    da = sub.add_parser(
        "debian-auto",
        help="Debian tracker verdicts on new package versions: fixed -> not affected, an earlier "
        "accepted risk carried while Debian has no fix; runs in every dt2dojo round; dry run "
        "unless --apply",
    )
    da.add_argument("--apply", action="store_true", help="write (DT_MAINTENANCE_API_KEY)")
    da.add_argument(
        "--accept-minor",
        action="store_true",
        help="also accept, for 90 days, P3/P4 findings without a fix that Debian calls minor "
        "(what the rounds do with VULNFLOW_DEBIAN_ACCEPT=1)",
    )

    bb = sub.add_parser(
        "brew-backports",
        help="findings Homebrew already patched (the agent's vulnflow:homebrew:resolves) -> not "
        "affected; runs in every dt2dojo round; dry run unless --apply",
    )
    bb.add_argument("--apply", action="store_true", help="write (DT_MAINTENANCE_API_KEY)")
    gr = sub.add_parser(
        "go-reach",
        help="Go findings govulncheck says the binary can't reach (the agent's "
        "vulnflow:govulncheck:* properties) -> not affected, and back when reachable again; "
        "in every dt2dojo round with VULNFLOW_GO_REACH=1; dry run unless --apply",
    )
    gr.add_argument("--apply", action="store_true", help="write (DT_MAINTENANCE_API_KEY)")
    vx = sub.add_parser(
        "vex",
        help="our triage decisions as CycloneDX VEX (export), or a VEX file's not_affected "
        "statements into ours (import, dry run unless --apply); docs/operations.md",
    )
    vxs = vx.add_subparsers(dest="vex_cmd", required=True)
    vxe = vxs.add_parser("export", help="one CycloneDX VEX document per project")
    vxe.add_argument("--team", help="only this team's projects")
    vxe.add_argument("--project", default="", help="NAME or NAME@VERSION (default: all)")
    vxe.add_argument(
        "--out", type=Path, help="write <project>.vex.cdx.json here (needed for more than one)"
    )
    vxi = vxs.add_parser(
        "import", help="apply a CycloneDX VEX or OpenVEX file's not_affected statements"
    )
    vxi.add_argument("file", type=Path)
    vxi.add_argument("--project", required=True, help="NAME or NAME@VERSION it is about")
    vxi.add_argument("--apply", action="store_true", help="write (DT_MAINTENANCE_API_KEY)")

    du = sub.add_parser(
        "duplicates",
        help="suppress all but one finding of each alias group (one vulnerability under several "
        "ids, e.g. GHSA and PYSEC); runs in every dt2dojo round; dry run unless --apply",
    )
    du.add_argument("--team", default=None, help="only this team (default: all)")
    du.add_argument("--apply", action="store_true", help="write (DT_MAINTENANCE_API_KEY)")
    du.add_argument("--verbose-groups", action="store_true", help="also list triaged groups left alone")

    st = sub.add_parser(
        "stats",
        help="where the open findings come from: counts per project kind, project, component, "
        "ecosystem and advisory source (findings that are aliases of each other count once)",
    )
    st.add_argument("--team", default=None, help="only this team (default: all)")
    st.add_argument("--top", type=int, default=20, metavar="N", help="rows per table (0 = all)")
    st.add_argument("--json", action="store_true")

    ig = sub.add_parser(
        "ignore",
        help="mark reviewed findings (a file edited down from `debian --json` or "
        "`disputed --json`) as not affected in Dependency-Track; dry run unless --apply",
    )
    ig.add_argument(
        "--from",
        dest="review",
        type=Path,
        default=None,
        metavar="FILE",
        help="a review file; or select open findings with --component/--vuln/--reason",
    )
    _selection_args(ig, reason=True)
    ig.add_argument("--apply", action="store_true", help="write to Dependency-Track")
    ig.add_argument(
        "--state",
        choices=("NOT_AFFECTED", "FALSE_POSITIVE", "EXPLOITABLE"),
        default="NOT_AFFECTED",
        help="EXPLOITABLE = an accepted risk; needs --response",
    )
    ig.add_argument(
        "--response",
        choices=("WILL_NOT_FIX", "CAN_NOT_FIX"),
        default=None,
        help="DT analysisResponse, for --state EXPLOITABLE",
    )
    ig.add_argument(
        "--review-by",
        type=date.fromisoformat,
        default=None,
        metavar="YYYY-MM-DD",
        help="adds 'review by <date>' to the comment; after that day `prune` (dt2dojo) lifts the "
        "suppression, so the finding shows up again (also in DefectDojo)",
    )
    ig.add_argument("--justification", default=None, help="DT analysisJustification, optional")
    ig.add_argument(
        "--overwrite",
        action="store_true",
        help="also replace a finding somebody already triaged, or correct the justification/response "
        "of one already suppressed in this state (default: leave those alone)",
    )

    ui = sub.add_parser(
        "unignore",
        help="undo `ignore`: put back the analysis it replaced, only where a finding is still "
        "as vulnflow left it; dry run unless --apply",
    )
    ui.add_argument(
        "--from",
        dest="review",
        type=Path,
        default=None,
        metavar="FILE",
        help="only the findings in this review file (default: everything in the ledger "
        "that was not reverted; needed for findings ignored before the ledger existed)",
    )
    _selection_args(ui, reason=False)
    ui.add_argument("--apply", action="store_true", help="write to Dependency-Track")
    ui.add_argument(
        "--state",
        choices=("NOT_AFFECTED", "FALSE_POSITIVE", "EXPLOITABLE"),
        default="NOT_AFFECTED",
        help="with --from and no ledger entry: the state `ignore` set",
    )
    ui.add_argument(
        "--forget-changed",
        action="store_true",
        help="with --apply: drop ledger entries of findings somebody changed since (their "
        "decision stands), so they stop showing up in every later unignore",
    )

    u = sub.add_parser("upload-sbom", help="upload a CycloneDX SBOM to DT, tagged by team")
    u.add_argument("--team", required=True)
    u.add_argument("--name", required=True)
    u.add_argument("--version", default="")
    u.add_argument("--file", required=True, type=Path)
    u.add_argument("--tag", action="append", default=[], help="extra tags")

    mc = sub.add_parser(
        "machines", help="list own hosts by group and flag those that stopped pushing SBOMs"
    )
    mc.add_argument("--stale-days", type=float, default=2.0, metavar="DAYS")

    ab = sub.add_parser(
        "agent-bundle",
        help="per host: agent config.json + its own DT API key, for Ansible to copy (see docs/sboms.md)",
    )
    ab.add_argument("hosts", nargs="*")
    ab.add_argument("--all", action="store_true", help="every host in machines.toml")
    ab.add_argument("--out", default="data/agents", help="directory for <host>/config.json + key")
    ab.add_argument("--rotate", action="store_true", help="new key even if the old one works")

    sub.add_parser(
        "oidc-clients",
        help="tsidp clients.json entries for vulnflow's services; creates OPENCVE_OIDC_SECRET",
    )
    sub.add_parser(
        "access-policy",
        help="print the tailnet policy grants for [access.*] in machines.toml (tsidp groups claim)",
    )
    sub.add_parser(
        "dt-acl",
        help="DT portfolio access control: each agent/CI team writes only its own projects "
        "(runs with agent-bundle and ci-key, and hourly from ./vulnflow.sh schedule)",
    )

    ss = sub.add_parser(
        "suggest-subscriptions",
        help="suggest OpenCVE subscriptions from what Dependency-Track has seen (prints TOML)",
    )
    ss.add_argument("--top", type=int, default=40, help="per team (default 40)")
    ss.add_argument("--libraries", action="store_true", help="include pypi/npm/golang/... libraries")
    ss.add_argument("--min-cves", type=int, default=1, help="leave out names with fewer CVEs")
    ss.add_argument(
        "--list-skipped", action="store_true", help="list the names left out, not just counts"
    )
    ar = sub.add_parser("agent-revoke", help="delete a host's DT team agent-<host> and its keys")
    ar.add_argument("hosts", nargs="+")
    ck = sub.add_parser(
        "ci-key",
        help="per CI pipeline: DT team ci-<name> with an upload-only key (see docs/sboms.md)",
    )
    ck.add_argument("names", nargs="+", help="one per repository, e.g. its name")
    ck.add_argument("--out", default="data/ci", help="directory for <name>/key")
    ck.add_argument("--rotate", action="store_true", help="new key even if the old one works")
    cr = sub.add_parser("ci-revoke", help="delete a pipeline's DT team ci-<name> and its keys")
    cr.add_argument("names", nargs="+")

    b = sub.add_parser(
        "dt-bootstrap", help="first-run Dependency-Track setup: admin password, team, API key"
    )
    b.add_argument("--team-name", default="vulnflow")
    b.add_argument(
        "--wait",
        type=float,
        default=600,
        metavar="SECONDS",
        help="how long to wait for the API server to come up",
    )

    mmb = sub.add_parser(
        "mm-bootstrap",
        help="local chat (Mattermost): admin, team, channels 'alerts' and 'soc', their webhooks",
    )
    mmb.add_argument("--wait", type=float, default=300, metavar="SECONDS")
    ddb = sub.add_parser("dd-bootstrap", help="first-run DefectDojo setup: API key for admin")
    ddb.add_argument("--wait", type=float, default=900, metavar="SECONDS")

    sub.add_parser(
        "opencve-bootstrap",
        help="create OpenCVE projects/subscriptions from the inventory "
        "(org + token come from vulnflow.sh opencve-bootstrap)",
    )
    owi = sub.add_parser(
        "opencve-webhook-input",
        help="print the input line for stacks/opencve/bootstrap_webhooks.py (contains the "
        "webhook token: pipe it, don't log it)",
    )
    owi.add_argument("--webhook-url", default=None, help="default: $VULNFLOW_WEBHOOK_URL")

    sub.add_parser("env-set", help="read KEY=VALUE lines from stdin into the .env file")
    ge = sub.add_parser(
        "glue-env",
        help="write data/glue/<service>.env: the .env lines the receiver and dt2dojo need",
    )
    ge.add_argument("--out", default="data/glue", help="directory (default: data/glue)")
    es = sub.add_parser(
        "env-sync",
        help="add keys that are new in .env.example to the .env file, with their comments "
        "and defaults (existing values are never changed)",
    )
    es.add_argument("--example", default=".env.example", metavar="FILE")
    es.add_argument("--dry-run", action="store_true", help="show what would be added")

    rpt = sub.add_parser(
        "report",
        help="daily/weekly digest: updates, new P1/P2 alerts, new and resolved findings, "
        "stale hosts; pqc: post-quantum readiness for the migration's owner (#226) "
        "(./vulnflow.sh report mails it)",
    )
    rpt.add_argument("kind", choices=("daily", "weekly", "pqc"))
    rpt.add_argument(
        "--alerts", type=Path, default=None, metavar="FILE", help="the receiver's alerts.jsonl"
    )
    rpt.add_argument(
        "--kev-log", type=Path, default=None, metavar="FILE", help="kev-watch's kev-new.jsonl"
    )
    rpt.add_argument("--stale-days", type=float, default=2.0, metavar="DAYS")
    rpt.add_argument(
        "--quiet", action="store_true", help="print nothing when there is nothing to act on"
    )
    rpt.add_argument("--no-save", action="store_true", help="do not record this run (a preview)")
    rpt.add_argument(
        "--mime",
        action="store_true",
        help="print a whole mail for `sendmail -t` (text/plain Markdown + text/html); needs --to",
    )
    rpt.add_argument("--to", default="", help="recipient(s) for --mime, comma-separated")

    tu = sub.add_parser(
        "tui",
        help="terminal UI: findings (filter, details, mark like `ignore`), alerts, hosts, updates",
    )
    tu.add_argument(
        "--alerts", type=Path, default=None, metavar="FILE", help="the receiver's alerts.jsonl"
    )

    sub.add_parser(
        "check-updates",
        help="newer DefectDojo/OpenCVE/Dependency-Track releases (7-day cooldown) and pinned "
        "versions not deployed yet",
    )

    up = sub.add_parser(
        "upgrade-plan",
        help="what `./vulnflow.sh upgrade auto` would change in one stack: pinned images and "
        "refs that differ from the running ones (offline; the script collects the input)",
    )
    up.add_argument("stack", choices=("dtrack", "dojo", "opencve", "chat"))
    up.add_argument(
        "--config",
        type=Path,
        required=True,
        metavar="FILE",
        help="`docker compose config --format json` of the stack's files in the repository",
    )
    up.add_argument(
        "--containers",
        type=Path,
        required=True,
        metavar="FILE",
        help='"<service>\\t<image>" per container of the stack (docker inspect)',
    )
    up.add_argument("--example", type=Path, default=Path(".env.example"), help=argparse.SUPPRESS)

    sub.add_parser(
        "completion",
        help="print the bash/zsh completion for vulnflow.sh and `vulnflow` (alias of python3 -m "
        "vulnflow); load it with: source <(./vulnflow.sh completion)",
    ).add_argument("--script", default=None, help="vulnflow.sh to read the commands from")
    # the completion script's helper: host names from machines.toml (not in the help)
    sub.add_parser("_complete").add_argument("what", choices=("hosts",))
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    a = ap.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if a.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    load_dotenv(a.env_file)
    a.machines = a.machines or env("VULNFLOW_MACHINES") or "machines.toml"
    if a.cmd == "env-set":
        return _env_set(a.env_file)
    if a.cmd == "glue-env":
        from .envscope import write_glue_env

        for f in write_glue_env(a.env_file, a.out):
            print(f"  ok    {f}")
        return 0
    if a.cmd == "env-sync":
        return _env_sync(a.env_file, a.example, a.dry_run)
    if a.cmd == "dd-bootstrap":
        return _dd_bootstrap(a.env_file, a.wait)
    if a.cmd == "mm-bootstrap":
        mm_inv = load_inventory(a.inventory)
        mm_machines = load_machines(a.machines, mm_inv.teams)
        add_subscriptions(mm_inv, mm_machines)
        for w in chat_channel_warnings(mm_machines.chat_channels, mm_inv.teams):
            print(f"  warn  {w}")
        return _mm_bootstrap(a.env_file, a.wait, mm_machines)
    if a.cmd == "completion":
        from .completion import bash_script

        print(bash_script(ap, Path(a.script) if a.script else None), end="")
        return 0
    if a.cmd == "_complete":
        from .completion import host_names

        print("\n".join(host_names(Path(a.machines))))
        return 0
    if a.cmd == "web":
        from .web import render as render_start_page
        from .web import serve as serve_start_page

        serve_start_page(
            render_start_page(_start_page_services()),
            a.host,
            a.port or int(env("VULNFLOW_WEB_PORT", "8381") or 8381),
        )
        return 0
    if a.cmd == "upgrade-plan":
        from .upstreams import upgrade_plan

        for step in upgrade_plan(
            a.stack,
            json.loads(a.config.read_text() or "{}"),
            a.containers.read_text(),
            Path(a.env_file),
            a.example,
        ):
            print(step)
        return 0
    if a.cmd == "check-updates":
        from .upstreams import check, report

        print(report(check(Path("."), Path(a.env_file))))
        return 0
    inv = load_inventory(a.inventory)
    data_dir = Path(a.data_dir)
    if a.cmd in ("sync", "opencve-bootstrap", "suggest-subscriptions", "dt2dojo", "kev-watch"):
        # the detailed subscriptions live in machines.toml (not in git); kev-watch matches
        # new KEV entries against them
        add_subscriptions(inv, load_machines(a.machines, inv.teams))

    if a.cmd == "suggest-subscriptions":
        from .subscriptions import suggest

        dt = _dtrack(required=True)
        if dt is None:  # unreachable: required=True exits first
            return 2
        oc = None
        if env("OPENCVE_TOKEN"):  # quietly: stdout is the TOML to paste
            base = env("OPENCVE_API_URL") or env("OPENCVE_URL", "http://localhost")
            oc = OpenCVE(base, env("OPENCVE_ORG", required=True), env("OPENCVE_TOKEN"))
        print(
            suggest(
                inv,
                dt,
                opencve=oc,
                top=a.top,
                min_cves=a.min_cves,
                libraries=a.libraries,
                list_skipped=a.list_skipped,
            )
        )
        return 0

    if a.cmd == "sync":
        rep = sync_inventory(
            inv,
            opencve=_opencve(),
            dtrack=_dtrack(),
            dojo=_dojo(),
            create_projects=a.create_projects,
            dry_run=a.dry_run,
        )
        rep.print()
        return 1 if rep.errors else 0

    if a.cmd == "dt2dojo":
        dt, dd = _dtrack(required=True), _dojo(required=True)
        if dt is None or dd is None:  # unreachable: required=True exits first
            return 2
        maint = None if a.no_prune else _maintenance_dt()
        if maint is None and not a.no_prune:
            print(
                "  skip  prune (DT_MAINTENANCE_API_KEY not set; ./vulnflow.sh dt-bootstrap creates it)"
            )
        while True:
            if a.loop:
                _wait_for_dt(dt)
            machines = load_machines(a.machines, inv.teams)  # reread: edits apply next round
            ranker = _ranker(inv, dt, data_dir, machines)
            if not a.no_finding_watch:
                ranker.record = []
            from .debian import DebianTracker

            tracker = DebianTracker(data_dir)  # one per round: debian-auto and the fixes file
            rep = dt_to_dojo(
                inv,
                dt,
                dd,
                dry_run=a.dry_run,
                maintenance=maint,
                machines=machines,
                ranker=ranker,
                data_dir=data_dir,
                go_reach=env_flag("VULNFLOW_GO_REACH"),
                debian_accept=env_flag("VULNFLOW_DEBIAN_ACCEPT", False),
                tracker=tracker,
            )
            if not a.dry_run and not a.no_fixes_file:
                from .fixfile import FILE, update

                try:
                    written, fix_errors = update(inv, dt, data_dir, machines, ranker, tracker)
                    if written:
                        rep.done.append(f"fixes: {FILE} written for the start page")
                except Exception as err:  # the round's other work is done
                    fix_errors = [f"{type(err).__name__}: {err}"]
                rep.errors += [f"fixes file: {msg}" for msg in fix_errors]
            if not a.dry_run and not a.no_pqc_file:
                from . import pqcfile

                try:
                    written, pqc_errors = pqcfile.update(
                        inv, dt, data_dir, machines, opencbom=env_flag("VULNFLOW_OPENCBOM", False)
                    )
                    if written:
                        rep.done.append(f"pqc: {pqcfile.FILE} written for the start page and TUI")
                except Exception as err:  # the round's other work is done
                    pqc_errors = [f"{type(err).__name__}: {err}"]
                rep.errors += [f"pqc file: {msg}" for msg in pqc_errors]
            if ranker.vectors is not None:
                ranker.vectors.save()
            rep.print()
            kev_rc = 0 if a.no_kev_watch else _kev_watch(inv, dt, data_dir, a.dry_run)
            fw_rc = 0
            if ranker.record is not None and not a.dry_run:
                # dry runs import nothing, so nothing was ranked
                fw_rc = _finding_watch(
                    inv,
                    ranker.record,
                    data_dir,
                    dry_run=False,
                    channels=list(machines.chat_channels.values()),
                )
            gh_rc = 0
            if not a.no_github_sboms:
                gh_rc = _github_sboms(a, inv, dt, dry_run=a.dry_run, force=False)
            dev_rc = 0
            if not a.no_device_sboms and machines.devices:
                dev_rc = _device_sboms(a, inv, dt, machines, dry_run=a.dry_run, force=False)
            if not a.loop:
                return 1 if rep.errors or kev_rc or fw_rc or gh_rc or dev_rc else 0
            time.sleep(a.loop)

    if a.cmd == "newsletter":
        return _newsletter(a, inv, data_dir)

    if a.cmd == "priorities":
        return _priorities(a, inv, data_dir)

    if a.cmd == "schema":
        from .schema import render

        sys.stdout.write(render(inv))
        return 0

    if a.cmd == "context":
        from .context import apply_context, unknown_toml

        maint = _maintenance_dt()
        if maint is None:
            print(
                "  error context needs DT_MAINTENANCE_API_KEY (./vulnflow.sh dt-bootstrap)",
                file=sys.stderr,
            )
            return 2
        machines = load_machines(a.machines, inv.teams)
        cxr = apply_context(inv, machines, maint, apply=a.apply and not a.toml)
        if a.toml:
            import tomllib

            mp = Path(a.machines)
            raw = tomllib.loads(mp.read_text(encoding="utf-8")) if mp.is_file() else {}
            sys.stdout.write(unknown_toml(machines, raw, cxr.unknown_projects))
            print(f"  {len(cxr.unknown_projects)} project(s) without context", file=sys.stderr)
            for msg in cxr.errors:
                print(f"  error {msg}", file=sys.stderr)
            return 1 if cxr.errors else 0
        for line in cxr.changed:
            print(f"  {'set ' if a.apply else 'would'}  {line}")
        if a.unknown:
            for label in cxr.unknown:
                print(f"  ?     {label}: no exposure/criticality in machines.toml")
        print(
            f"  {len(cxr.changed)} project(s) {'changed' if a.apply else 'to change'}, "
            f"{len(cxr.unknown)} without context" + ("" if a.apply else " (dry run; --apply writes)")
        )
        for msg in cxr.errors:
            print(f"  error {msg}", file=sys.stderr)
        return 1 if cxr.errors else 0

    if a.cmd == "kev-watch":
        return _kev_watch(inv, _dtrack(), data_dir, a.dry_run)

    if a.cmd == "finding-watch":
        from .ranking import VECTOR_FILE, VectorCache, rank_findings

        dt = _dtrack(required=True)
        if dt is None:  # unreachable: required=True exits first
            return 2
        errors: list[str] = []
        fw_machines = load_machines(a.machines, inv.teams)
        ranked = rank_findings(
            inv,
            dt,
            _kev_index(data_dir),
            VectorCache(dt, data_dir / VECTOR_FILE),
            errors,
            machines=fw_machines,
        )
        for msg in errors:
            print(f"  error finding-watch: {msg}", file=sys.stderr)
        chans = list(fw_machines.chat_channels.values())
        return _finding_watch(inv, ranked, data_dir, a.dry_run, chans) or (1 if errors else 0)

    if a.cmd == "fixes":
        return _fixes(a, inv)
    if a.cmd == "patches":
        from .patches import patched_findings

        if a.team and a.team not in inv.teams:
            print(f"  error unknown team {a.team!r}; choose from {sorted(inv.teams)}", file=sys.stderr)
            return 2
        dt = _dtrack(required=True)
        if dt is None:  # unreachable: required=True exits first
            return 2
        rows, unknown, unversioned, pseudo, debian, errors = patched_findings(
            inv, dt, a.team, osv=OSV() if a.osv else None
        )
        if a.json:
            print(json.dumps([asdict(r) for r in rows], indent=2))
        else:
            for r in rows:
                print(
                    f"{r.severity or '-':8} {r.team}/{project_label(r.project, r.project_version)}: "
                    f"{r.component} {r.version} "
                    f"{r.vuln_id} -> {r.recommended or r.patched}{' (osv)' if r.via == 'osv' else ''}"
                )
        print(
            f"  {len(rows)} finding(s) with a patched release; {unknown} without a recorded fix "
            "(unknown, not 'no fix')"
            + (
                f"; {unversioned} skipped: component version unknown (the SBOM tool could not "
                "resolve it, so every CVE of the package matches; fix the SBOM, not the package)"
                if unversioned
                else ""
            )
            + (
                f"; {pseudo} skipped: Go pseudo-version (built from a commit, so every advisory "
                "matches; check the commit date in the version instead)"
                if pseudo
                else ""
            )
            + (
                f"; {debian} on Debian packages left out: the fix depends on the release, "
                "see `vulnflow debian`"
                if debian
                else ""
            ),
            file=sys.stderr,
        )
        for msg in errors:
            print(f"  error {msg}", file=sys.stderr)
        return 1 if errors else 0

    if a.cmd == "github-sboms":
        dt = _dtrack(required=True)
        if dt is None:  # unreachable: required=True exits first
            return 2
        if not load_machines(a.machines, inv.teams).github:
            print(f"  skip  github-sboms: no [github.*] in {a.machines}")
            return 0
        return _github_sboms(a, inv, dt, dry_run=a.dry_run, force=a.force)

    if a.cmd == "device-sboms":
        dt = _dtrack(required=True)
        if dt is None:  # unreachable: required=True exits first
            return 2
        machines = load_machines(a.machines, inv.teams)
        if not machines.devices:
            where = env("VULNFLOW_DEVICES") or "devices.csv"
            print(f"  skip  device-sboms: no devices in {where}")
            return 0
        return _device_sboms(a, inv, dt, machines, dry_run=a.dry_run, force=a.force)

    if a.cmd == "prune":
        from .prune import prune

        maint = _maintenance_dt()
        if maint is None:
            print(
                "  error DT_MAINTENANCE_API_KEY not set; ./vulnflow.sh dt-bootstrap creates team "
                "vulnflow-maintenance and its key",
                file=sys.stderr,
            )
            return 2
        from .machines import agent_project

        prune_res = prune(
            inv,
            maint,
            _dojo() if a.apply else None,
            apply=a.apply,
            superseded_days=a.superseded_days,
            gone_days=a.gone_days,
            trusted=agent_project(load_machines(a.machines, inv.teams)),
        )
        for line in prune_res.reactivated:
            print(f"  reactivate  {line}")
        for line in prune_res.reopened:
            print(f"  reopen      {line}")
        for line in prune_res.deactivated:
            print(f"  deactivate  {line}")
        for line in prune_res.carried:
            print(f"  carry       {line}")
        for line in prune_res.claims_reopened:
            print(f"  reopen      {line} (an SBOM property's decision)")
        print(
            f"  {len(prune_res.carried)} decision(s) carried forward, {len(prune_res.deactivated)} "
            f"project(s) deactivated, {len(prune_res.reactivated)} reactivated, "
            f"{len(prune_res.reopened)} past their review date, "
            f"{len(prune_res.claims_reopened)} SBOM-property decision(s) reopened"
            + ("" if a.apply else "; dry run, add --apply"),
            file=sys.stderr,
        )
        for msg in prune_res.errors:
            print(f"  error {msg}", file=sys.stderr)
        return 1 if prune_res.errors else 0

    if a.cmd == "ignore":
        return _ignore(a, inv)

    if a.cmd == "unignore":
        return _unignore(a)

    if a.cmd == "vendor":
        from .vendors import ACTIONS as VENDOR_ACTIONS
        from .vendors import VENDOR_NAMES, vendor_findings

        if not (a.ubuntu or a.redhat):
            print(
                "  error choose --ubuntu and/or --redhat. This asks ubuntu.com / "
                "access.redhat.com about each CVE id found on their packages (nothing else is "
                "sent, but the list shows which CVEs affect you), so it is not done by default",
                file=sys.stderr,
            )
            return 2
        if a.team and a.team not in inv.teams:
            print(f"  error unknown team {a.team!r}; choose from {sorted(inv.teams)}", file=sys.stderr)
            return 2
        dt = _dtrack(required=True)
        if dt is None:  # unreachable: required=True exits first
            return 2

        def _notify(vendor: str, n: int) -> None:
            print(
                f"  asking {VENDOR_NAMES[vendor]} about {n} CVE id(s) (cached for 24 h)", file=sys.stderr
            )

        vres = vendor_findings(
            inv, dt, data_dir, ubuntu=a.ubuntu, redhat=a.redhat, team=a.team, notify=_notify
        )
        vshown = [x for x in vres.rows if not a.action or x.action == a.action]
        if a.json:
            print(json.dumps([asdict(x) for x in vshown], indent=2))
        else:
            for vrow in vshown:
                extra = (
                    f" [{vrow.pocket}]"
                    if vrow.pocket not in ("", "security", "updates", "release")
                    else ""
                )
                note = f" ({vrow.note})" if vrow.note and vrow.action == "wontfix" else ""
                print(
                    f"{vrow.vendor_severity or '-':10} {vrow.action:12} "
                    f"{vrow.team}/{project_label(vrow.project, vrow.project_version)}: "
                    f"{vrow.component} {vrow.version} {vrow.vuln_id} "
                    f"({VENDOR_NAMES[vrow.vendor]} {vrow.package}, {vrow.release}) "
                    f"fix: {vrow.fixed or '-'}{extra}{note}"
                )
        counts = ", ".join(f"{sum(1 for x in vres.rows if x.action == k)} {k}" for k in VENDOR_ACTIONS)
        seen = ", ".join(f"{n} {VENDOR_NAMES[k]}" for k, n in vres.considered.items()) or "none"
        print(
            f"  findings on vendor packages: {seen}. {len(vres.rows)} with a vendor entry"
            f"{f', {len(vshown)} shown' if a.action else ''}: {counts}; {vres.unmatched} without "
            "a usable entry (unknown release, other package name or no record)",
            file=sys.stderr,
        )
        for msg in vres.errors:
            print(f"  error {msg}", file=sys.stderr)
        return 1 if vres.errors else 0

    if a.cmd == "where":
        from .where import locate

        if a.team and a.team not in inv.teams:
            print(f"  error unknown team {a.team!r}; choose from {sorted(inv.teams)}", file=sys.stderr)
            return 2
        dt = _dtrack(required=True)
        if dt is None:  # unreachable: required=True exits first
            return 2
        located, errors = locate(inv, dt, a.name, a.version, a.project, a.team)
        if a.json:
            print(json.dumps([asdict(loc) for loc in located], indent=2))
        else:
            for loc in located:
                print(
                    f"{loc.team}/{project_label(loc.project, loc.project_version)}: {loc.component} "
                    f"{loc.version}  {', '.join(loc.paths) or '(no path recorded)'}"
                )
        print(f"  {len(located)} component(s) found", file=sys.stderr)
        for msg in errors:
            print(f"  error {msg}", file=sys.stderr)
        return 1 if errors else 0

    if a.cmd == "pqc":
        from . import opencbom
        from .machines import agent_project
        from .pqc import (
            code_crypto,
            code_lines,
            device_crypto,
            device_lines,
            host_crypto,
            host_lines,
            readiness,
            text_lines,
            weigh,
        )

        if a.team and a.team not in inv.teams:
            print(f"  error unknown team {a.team!r}; choose from {sorted(inv.teams)}", file=sys.stderr)
            return 2
        dt = _dtrack(required=True)
        if dt is None:  # unreachable: required=True exits first
            return 2
        cache: dict[str, list[dict[str, Any]]] = {}
        pq_rows, errors = readiness(inv, dt, a.team, cache)
        machines = load_machines(a.machines, inv.teams)
        hosts, host_errors = host_crypto(inv, dt, agent_project(machines), a.team, cache)
        code, code_errors = code_crypto(inv, dt, a.team, cache)
        devices = device_crypto(machines.devices, a.team)
        weigh(machines, hosts, code, devices)
        errors += host_errors + code_errors
        deps = None
        if env_flag("VULNFLOW_OPENCBOM", False):
            deps, dep_errors = opencbom.dependency_crypto(inv, dt, data_dir, machines, a.team, cache)
            errors += [e for e in dep_errors if e not in errors]
        if a.json:
            out: dict[str, Any] = {
                "libraries": [r.to_json() for r in pq_rows],
                "hosts": [h.to_json() for h in hosts],
                "code": [c.to_json() for c in code],
                "devices": [d.to_json() for d in devices],
            }
            if deps is not None:
                out["dependencies"] = deps.to_json()
            print(json.dumps(out, indent=2))
        else:
            lines = [
                *text_lines(pq_rows, everything=a.all),
                "",
                *host_lines(hosts),
                "",
                *code_lines(code),
                "",
                *([*opencbom.text_lines(deps, everything=a.all), ""] if deps is not None else []),
                *device_lines(devices),
            ]
            for line in lines:
                print(line)
        for msg in errors:
            print(f"  error {msg}", file=sys.stderr)
        return 1 if errors else 0

    if a.cmd == "debian-auto":
        from .debauto import auto_triage, minor_policy
        from .debian import DebianTracker

        maint = _maintenance_dt()
        if maint is None:
            print(
                "  error DT_MAINTENANCE_API_KEY not set; ./vulnflow.sh dt-bootstrap creates team "
                "vulnflow-maintenance and its key",
                file=sys.stderr,
            )
            return 2
        policy = None
        if a.accept_minor or env_flag("VULNFLOW_DEBIAN_ACCEPT", False):
            rk = _ranker(inv, maint, data_dir, load_machines(a.machines, inv.teams))
            policy = minor_policy(inv, rk.kev, rk.vectors, rk.machines)
            if policy is None:
                print("  error no KEV catalog: nothing accepted as minor", file=sys.stderr)
        dr = auto_triage(
            inv,
            maint,
            DebianTracker(data_dir),
            apply=a.apply,
            ledger=data_dir / "ignored.jsonl",
            policy=policy,
        )
        for line in dr.written:
            print(f"  {'write' if a.apply else 'would'}  {line}")
        for e in dr.errors:
            print(f"  error {e}", file=sys.stderr)
        print(
            f"  {len(dr.written)} finding(s) {'written' if a.apply else 'to write'}, {dr.already} "
            f"already done, {dr.kept} triaged by somebody else"
            + ("" if a.apply else "; dry run, add --apply"),
            file=sys.stderr,
        )
        return 1 if dr.errors else 0

    if a.cmd == "brew-backports":
        from .brewfix import backports

        maint = _maintenance_dt()
        if maint is None:
            print(
                "  error DT_MAINTENANCE_API_KEY not set; ./vulnflow.sh dt-bootstrap creates team "
                "vulnflow-maintenance and its key",
                file=sys.stderr,
            )
            return 2
        from .machines import agent_project

        br = backports(
            inv,
            maint,
            apply=a.apply,
            ledger=data_dir / "ignored.jsonl",
            trusted=agent_project(load_machines(a.machines, inv.teams)),
        )
        for line in br.written:
            print(f"  {'write' if a.apply else 'would'}  {line}")
        for e in br.errors:
            print(f"  error {e}", file=sys.stderr)
        print(
            f"  {len(br.written)} finding(s) {'written' if a.apply else 'to write'}, {br.already} "
            f"already done, {br.kept} triaged by somebody else"
            + (f", {br.gone} uploaded again meanwhile (rerun)" if br.gone else "")
            + (f", {br.untrusted} not an agent's project (left alone)" if br.untrusted else "")
            + ("" if a.apply else "; dry run, add --apply"),
            file=sys.stderr,
        )
        return 1 if br.errors else 0

    if a.cmd == "go-reach":
        from .goreach import reach

        maint = _maintenance_dt()
        if maint is None:
            print(
                "  error DT_MAINTENANCE_API_KEY not set; ./vulnflow.sh dt-bootstrap creates team "
                "vulnflow-maintenance and its key",
                file=sys.stderr,
            )
            return 2
        from .machines import agent_project

        gr = reach(
            inv,
            maint,
            apply=a.apply,
            ledger=data_dir / "ignored.jsonl",
            trusted=agent_project(load_machines(a.machines, inv.teams)),
        )
        for line in [*gr.written, *gr.reopened]:
            print(f"  {'write' if a.apply else 'would'}  {line}")
        for e in gr.errors:
            print(f"  error {e}", file=sys.stderr)
        print(
            f"  {len(gr.written)} closed, {len(gr.reopened)} reopened"
            f"{'' if a.apply else ' (to write)'}, {gr.already} already done, {gr.kept} triaged "
            "by somebody else"
            + (f", {gr.gone} uploaded again meanwhile (rerun)" if gr.gone else "")
            + (f", {gr.untrusted} not an agent's project (left alone)" if gr.untrusted else "")
            + ("" if a.apply else "; dry run, add --apply"),
            file=sys.stderr,
        )
        return 1 if gr.errors else 0

    if a.cmd == "vex":
        return _vex(a, inv, data_dir)

    if a.cmd == "triage-rules":
        from .rules import apply_rules

        maint = _maintenance_dt()
        if maint is None:
            print(
                "  error DT_MAINTENANCE_API_KEY not set; ./vulnflow.sh dt-bootstrap creates team "
                "vulnflow-maintenance and its key",
                file=sys.stderr,
            )
            return 2
        rules = load_machines(a.machines, inv.teams).triage_rules
        if not rules:
            print(f"  no [triage.*] rules in {a.machines}", file=sys.stderr)
            return 0
        rr = apply_rules(
            inv,
            maint,
            rules,
            apply=a.apply,
            ledger=data_dir / "ignored.jsonl",
            kev=_kev_index(data_dir),
        )
        for line in rr.written:
            print(f"  {'write' if a.apply else 'would'}  {line}")
        for line in rr.kept:
            print(f"  kept   {line}")
        for line in rr.kev_skipped:
            print(f"  kev    {line} (KEV-listed; set allow_kev = true to include)")
        for name in rr.expired:
            print(f"  expired {name}: review it and set a new review_by")
        for name in rr.unused:
            print(f"  unused {name}: matches no open finding")
        print(
            f"  {len(rules)} rule(s): {len(rr.written)} finding(s) "
            f"{'written' if a.apply else 'to write'}, {rr.already} already done, {len(rr.kept)} "
            f"triaged by somebody else" + ("" if a.apply else "; dry run, add --apply"),
            file=sys.stderr,
        )
        for msg in rr.errors:
            print(f"  error {msg}", file=sys.stderr)
        return 1 if rr.errors else 0

    if a.cmd == "duplicates":
        from .duplicates import suppress_duplicates

        if a.team and a.team not in inv.teams:
            print(f"  error unknown team {a.team!r}; choose from {sorted(inv.teams)}", file=sys.stderr)
            return 2
        maint = _maintenance_dt()
        if maint is None:
            print(
                "  error DT_MAINTENANCE_API_KEY not set; ./vulnflow.sh dt-bootstrap creates team "
                "vulnflow-maintenance and its key",
                file=sys.stderr,
            )
            return 2
        dup = suppress_duplicates(
            inv, maint, apply=a.apply, record_path=data_dir / "duplicates.json", team=a.team
        )
        for line in dup.restored:
            print(f"  restore   {line}")
        for line in dup.suppressed:
            print(f"  suppress  {line}")
        for line in dup.copied:
            print(f"  copy      {line}")
        if a.verbose_groups:
            for line in dup.left_alone:
                print(f"  leave     {line}")
        print(
            f"  {dup.groups} alias group(s): {len(dup.suppressed)} finding(s) to suppress, "
            f"{len(dup.copied)} to get the decision of an alias, "
            f"{len(dup.restored)} to keep open again, {len(dup.left_alone)} group(s) triaged by "
            "somebody and left alone" + ("" if a.apply else "; dry run, add --apply"),
            file=sys.stderr,
        )
        for msg in dup.errors:
            print(f"  error {msg}", file=sys.stderr)
        return 1 if dup.errors else 0

    if a.cmd == "stats":
        from . import stats as findings_stats

        if a.team and a.team not in inv.teams:
            print(f"  error unknown team {a.team!r}; choose from {sorted(inv.teams)}", file=sys.stderr)
            return 2
        dt = _dtrack(required=True)
        if dt is None:  # unreachable: required=True exits first
            return 2
        stats = findings_stats.collect(inv, dt, a.team)
        if a.json:
            print(json.dumps(findings_stats.to_json(stats, a.top), indent=2))
        else:
            from .fixfile import FILE

            head = findings_stats.headline(Path(a.data_dir) / FILE, a.team)
            print(findings_stats.render(stats, a.top, head))
        for msg in stats.errors:
            print(f"  error {msg}", file=sys.stderr)
        return 1 if stats.errors else 0

    if a.cmd == "disputed":
        from .disputed import NvdFeeds, disputed_findings

        if a.team and a.team not in inv.teams:
            print(f"  error unknown team {a.team!r}; choose from {sorted(inv.teams)}", file=sys.stderr)
            return 2
        dt = _dtrack(required=True)
        if dt is None:  # unreachable: required=True exits first
            return 2
        nvd = None
        if not a.no_nvd:
            nvd = NvdFeeds(data_dir, notify=lambda msg: print(f"  {msg}", file=sys.stderr))
        res = disputed_findings(inv, dt, a.team, nvd=nvd, any_version_years=a.any_version_years)
        if a.json:
            print(json.dumps([asdict(x) for x in res.rows], indent=2))
        else:
            for x in res.rows:
                print(
                    f"{x.marker:11} {x.team}/{project_label(x.project, x.project_version)}: "
                    f"{x.component} {x.version} {x.reason}"
                )
        print(
            f"  {len(res.rows)} of {res.checked} open finding(s) are marked disputed, rejected, "
            "unsupported or any-version (a marker is a reason to review, not a verdict)"
            + (
                "; NVD feeds skipped (--no-nvd): only the old description prefix was checked, "
                "which current NVD records no longer carry"
                if nvd is None
                else f"; {res.unchecked} CVE finding(s) not in the NVD feeds (too new, or the "
                "feed could not be read)"
            ),
            file=sys.stderr,
        )
        for msg in res.errors:
            print(f"  error {msg}", file=sys.stderr)
        return 1 if res.errors else 0

    if a.cmd == "debian":
        from .debian import ACTIONS, DebianTracker, debian_findings

        if a.team and a.team not in inv.teams:
            print(f"  error unknown team {a.team!r}; choose from {sorted(inv.teams)}", file=sys.stderr)
            return 2
        dt = _dtrack(required=True)
        if dt is None:  # unreachable: required=True exits first
            return 2
        drows, unmatched, errors = debian_findings(
            inv,
            dt,
            DebianTracker(data_dir),
            a.team,
            release=a.release,
            ignorable_only=a.ignorable,
        )
        shown = [r for r in drows if not a.action or r.action == a.action]
        if a.json:
            print(json.dumps([asdict(r) for r in shown], indent=2))
        else:
            for drow in shown:
                print(
                    f"{drow.urgency or '-':16} {drow.action:8} "
                    f"{drow.team}/{project_label(drow.project, drow.project_version)}: "
                    f"{drow.component} {drow.installed or drow.version} {drow.vuln_id} "
                    f"({drow.package}, {drow.release}) fix: {drow.fixed or '-'}"
                    + (f" ({drow.note})" if drow.note and drow.action != "fixed" else "")
                )
        by_action = {k: sum(1 for r in drows if r.action == k) for k in ACTIONS}
        print(
            f"  {len(drows)} finding(s) with a Debian tracker entry"
            f"{f', {len(shown)} shown' if a.action else ''}: "
            + ", ".join(f"{n} {k}" for k, n in by_action.items())
            + f"; {unmatched} CVE finding(s) on Debian components without an entry "
            "(no match, or release unknown: try --release)",
            file=sys.stderr,
        )
        for msg in errors:
            print(f"  error {msg}", file=sys.stderr)
        return 1 if errors else 0

    if a.cmd == "serve":
        from .receiver import Pipeline, chat_sender, serve

        triage = int(env("VULNFLOW_OPENCVE_TRIAGE_MAX_TIER", "0") or 0)
        machines = load_machines(a.machines, inv.teams)
        add_subscriptions(inv, machines)  # a channel names every team a CVE reaches
        for w in chat_channel_warnings(machines.chat_channels, inv.teams):
            logging.getLogger(__name__).warning("%s", w)
        channels = list(machines.chat_channels.values())
        pipe = Pipeline(
            inv,
            _enricher(data_dir),
            data_dir / "alerts.jsonl",
            chat_webhook=env("VULNFLOW_CHAT_WEBHOOK"),
            soc_webhook=env("VULNFLOW_SOC_WEBHOOK"),
            soc_min_tier=int(env("VULNFLOW_SOC_MIN_TIER", "1") or 1),
            opencve_url=env("OPENCVE_URL"),
            opencve=_opencve(),  # write-back (triage) and the "followed" check
            triage_max_tier=triage,
            channels=channels,
            channel_senders={
                c.name: chat_sender(env(c.webhook_env)) for c in channels if env(c.webhook_env)
            },
        )
        serve(
            pipe,
            env("VULNFLOW_WEBHOOK_TOKEN", required=True),
            a.host,
            a.port or int(env("VULNFLOW_PORT", "8380")),
        )
        return 0

    if a.cmd == "enrich":
        sigs = _enricher(data_dir).enrich(a.cves)
        for cid, sig in sigs.items():
            v = assess(a.cvss, sig, inv.rules)
            if a.json:
                print(json.dumps({**asdict(sig), "tier": v.tier, "reasons": v.reasons}))
            else:
                epss = (
                    f"{sig.epss:.4f} (p{(sig.epss_percentile or 0) * 100:.0f})"
                    if sig.epss is not None
                    else "n/a"
                )
                print(
                    f"{cid}: {v.name} | KEV={'yes' if sig.kev else 'no'} EPSS={epss} "
                    f"sightings={sig.sightings or '-'} | {'; '.join(v.reasons)}"
                )
        return 0

    if a.cmd == "dt-bootstrap":
        rc = _dt_bootstrap(a.env_file, a.team_name, a.wait)
        if rc == 0:
            load_dotenv(a.env_file)  # the maintenance key the bootstrap may have written
            rc = _dt_acl(a, inv)
        return rc

    if a.cmd == "opencve-bootstrap":
        return _opencve_bootstrap(inv)

    if a.cmd == "opencve-webhook-input":
        print(
            opencve_webhook_input(
                inv,
                a.webhook_url or env("VULNFLOW_WEBHOOK_URL", "http://vulnflow-receiver:8380/opencve"),
                env("VULNFLOW_WEBHOOK_TOKEN", required=True),
                env("OPENCVE_ORG", required=True),
            )
        )
        return 0

    if a.cmd == "machines":
        return _machines(a, inv)

    if a.cmd == "report":
        return _report(a, inv)

    if a.cmd == "tui":
        return _tui(a, inv)

    if a.cmd == "agent-bundle":
        rc = _agent_bundle(a, inv)
        return rc or _dt_acl(a, inv)

    if a.cmd == "dt-acl":
        return _dt_acl(a, inv, strict=True)

    if a.cmd == "oidc-clients":
        return _oidc_clients(a.env_file)

    if a.cmd == "access-policy":
        from .access import policy_snippet

        machines = load_machines(a.machines, inv.teams)
        if not machines.access:
            print(f"  warn  no [access.*] in {a.machines}: nobody gets a role", file=sys.stderr)
        sys.stdout.write(policy_snippet(machines.access))
        return 0

    if a.cmd == "agent-revoke":
        return _agent_revoke(a)

    if a.cmd == "ci-key":
        a.inv = inv
        return _ci_key(a)

    if a.cmd == "ci-revoke":
        return _ci_revoke(a)

    if a.cmd == "upload-sbom":
        team = inv.teams.get(a.team)
        if not team:
            print(f"unknown team '{a.team}', choose from {sorted(inv.teams)}", file=sys.stderr)
            return 2
        dt = _dtrack(required=True)
        if dt is None:  # unreachable: required=True exits first
            return 2
        token = dt.upload_bom(a.name, a.version, a.file.read_bytes(), [team.dtrack_tag, *a.tag])
        print(f"uploaded {a.file} -> {a.name}@{a.version or '-'} [{team.dtrack_tag}] token={token}")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
