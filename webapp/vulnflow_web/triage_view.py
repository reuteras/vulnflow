"""Triage from a phone (#198): open findings, one decision at a time, queued for dt2dojo.

The list comes from Dependency-Track with the page's read-only key (DT_WEB_API_KEY), as
the TUI builds it (vulnflow.findrows.load_findings: tier from ranking.py with
machines.toml's asset context; KEV from DT's own flag, the page has no KEV catalog). It is
cached for a few minutes: one round over every project's findings takes a while on a big
portfolio, and a phone on a train shouldn't wait for it on every tap.

A decision is not written here. It goes to the queue (vulnflow.triagequeue, mounted as
VULNFLOW_TRIAGE_QUEUE) and the next dt2dojo round applies it with the maintenance key,
checking it again. Who may decide: vulnflow-admin, or a team's triager or admin role
(claims vulnflow-<team>-triager / -admin); who may look: any role for the team, soc, admin.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

from vulnflow.findrows import FindingRow
from vulnflow.triage import ACCEPT_RESPONSES

TTL = 600.0  # seconds a loaded list is shown before it is loaded again
MIN_RELOAD = 60.0  # "reload" more often than this shows the cached list
PAGE = 30
# what the form offers -> (DT analysis state, response)
CHOICES: dict[str, tuple[str, str]] = {
    "not_affected": ("NOT_AFFECTED", ""),
    "false_positive": ("FALSE_POSITIVE", ""),
    **{f"accept_{r.lower()}": ("EXPLOITABLE", r) for r in ACCEPT_RESPONSES},
}
CHOICE_LABELS = {
    "not_affected": "Not affected",
    "false_positive": "False positive",
    "accept_will_not_fix": "Accept the risk: will not fix",
    "accept_can_not_fix": "Accept the risk: can not fix",
}


@dataclass
class Loaded:
    rows: list[FindingRow] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    at: float = 0.0  # time.time() of the load, 0 = never
    error: str = ""  # the whole load failed


class FindingsCache:
    """The open findings, loaded at most every MIN_RELOAD seconds (per gunicorn worker)."""

    def __init__(self, load: Callable[[], tuple[list[FindingRow], list[str]]], ttl: float = TTL):
        self._load = load
        self.ttl = ttl
        self._lock = threading.Lock()
        self._data = Loaded()
        self._mono = 0.0

    def get(self, reload: bool = False) -> Loaded:
        with self._lock:
            age = time.monotonic() - self._mono
            stale = not self._data.at or age > self.ttl or (reload and age > MIN_RELOAD)
            if stale:
                try:
                    rows, errors = self._load()
                    self._data = Loaded(rows, errors, time.time())
                except SystemExit as e:  # a config vulnflow refuses
                    self._data = Loaded(error=str(e), at=time.time())
                except Exception as e:  # DT unreachable: shown on the page
                    self._data = Loaded(error=f"{type(e).__name__}: {e}", at=time.time())
                self._mono = time.monotonic()
            return self._data

    def find(self, key: tuple[str, str, str]) -> FindingRow | None:
        return next((r for r in self.get().rows if r.key == key), None)


def loader(dt: Any, inventory: Path, machines: Path) -> Callable[[], tuple[list[FindingRow], list[str]]]:
    def load() -> tuple[list[FindingRow], list[str]]:
        from vulnflow.config import load_inventory, load_machines
        from vulnflow.findrows import load_findings

        inv = load_inventory(inventory)
        m = None
        if machines.is_file():
            try:
                m = load_machines(machines, inv.teams)
            except SystemExit:  # the config page says why; rank without asset context
                m = None
        errors: list[str] = []
        return load_findings(inv, dt, (), errors, None, m), errors

    return load


def parse_key(args: Any) -> tuple[str, str, str]:
    return (str(args.get("p", "")), str(args.get("c", "")), str(args.get("v", "")))


def finding_url(r: FindingRow) -> str:
    return (
        f"/triage/finding?p={quote(r.project_uuid)}&c={quote(r.component_uuid)}&v={quote(r.vuln_uuid)}"
    )


def dt_ui_url(env: dict[str, str]) -> str:
    """The Dependency-Track UI as the browser reaches it (as vulnflow's finding-watch)."""
    if env.get("DT_PUBLIC_UI_URL"):
        return env["DT_PUBLIC_UI_URL"].rstrip("/")
    api = env.get("DT_PUBLIC_API_URL", "")
    if not api:
        return ""
    u = urlsplit(api)
    port = env.get("DT_UI_PORT", "8181") or "8181"
    return urlunsplit((u.scheme, f"{u.hostname or ''}:{port}", "", "", ""))


def links(r: FindingRow, env: dict[str, str]) -> list[tuple[str, str]]:
    from vulnflow.purllinks import advisory_link, purl_links
    from vulnflow.web import browser_url

    out = []
    dt = browser_url(dt_ui_url(env))
    if dt and r.component_uuid:
        out.append(("Dependency-Track", f"{dt}/components/{quote(r.component_uuid)}"))
    if dt and r.source and r.vuln_id:
        out.append(
            (
                "DT vulnerability",
                f"{dt}/vulnerabilities/{quote(r.source, safe='')}/{quote(r.vuln_id, safe='')}",
            )
        )
    opencve = browser_url(env.get("OPENCVE_URL", ""))
    cve = r.vuln_id.upper().removeprefix("DEBIAN-")
    if opencve and cve.startswith("CVE-"):
        out.append(("OpenCVE", f"{opencve}/cve/{quote(cve)}"))
    dojo = browser_url(env.get("DD_SITE_URL", ""))
    if dojo:
        out.append(("DefectDojo", f"{dojo}/simple_search?query={quote(r.vuln_id, safe='')}"))
    public = advisory_link(r.vuln_id)
    if public:
        out.append(public)
    return [*out, *purl_links(r.purl)]  # where the component is made


def siblings(rows: list[FindingRow], r: FindingRow, teams: set[str]) -> list[FindingRow]:
    """The same vulnerability on the same component version elsewhere (other hosts or
    project versions) in `teams`: usually one decision covers all of them."""
    return [
        x
        for x in rows
        if x.vuln_id == r.vuln_id
        and x.component.lower() == r.component.lower()
        and x.version == r.version
        and x.team in teams
    ]


# project name prefixes (vulnflow/machines.py, devices.py) -> what the form calls them
KINDS = {
    "host": "hosts",
    "container": "containers",
    "code": "code projects",
    "net": "network devices",
}
MAX_NAMES = 5  # places named in a checkbox's label; the rest are counted


def kind_of(project: str) -> str:
    """host, container, code, net, or "" for any other project name."""
    prefix = project.partition(":")[0] if ":" in project else ""
    return prefix if prefix in KINDS else ""


@dataclass
class OtherGroup:
    """Other places with the same vulnerability on the same component version, of one kind:
    one checkbox on the form."""

    kind: str
    rows: list[FindingRow]

    @property
    def label(self) -> str:
        return f"Other {KINDS.get(self.kind, 'projects')}"

    @property
    def names(self) -> str:
        places = sorted({r.where.partition(":")[2] if self.kind else r.where for r in self.rows})
        more = len(places) - MAX_NAMES
        return ", ".join(places[:MAX_NAMES]) + (f" and {more} more" if more > 0 else "")


def other_groups(rows: list[FindingRow], r: FindingRow, teams: set[str]) -> list[OtherGroup]:
    """`siblings` of `r` other than `r` itself, by kind of project, in KINDS' order."""
    groups: dict[str, list[FindingRow]] = {}
    for x in siblings(rows, r, teams):
        if x.key != r.key:
            groups.setdefault(kind_of(x.project), []).append(x)
    order = [*KINDS, ""]
    return [OtherGroup(k, groups[k]) for k in order if k in groups]


def default_review(today: date) -> str:
    """Three months ahead, the form's suggestion (an accepted risk needs one)."""
    month = today.month + 3
    year = today.year + (month - 1) // 12
    month = (month - 1) % 12 + 1
    day = min(today.day, 28)
    return date(year, month, day).isoformat()
