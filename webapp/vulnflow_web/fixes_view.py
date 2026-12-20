"""The fixes on the start page (#216): what to change, and what that closes.

Read from the file every dt2dojo round writes (vulnflow.fixfile, mounted read-only as
VULNFLOW_FIXES_FILE); the page needs no DT key, no Debian tracker and no `data/`. Each
person sees their teams only: a fix shared with another team shows the person's own
places and finding count, not the other team's hosts.

Links: where the component is made (from the file, `vulnflow.purllinks`), and per
vulnerability and place the tools of our own: the start page's triage list, the
Dependency-Track vulnerability and component, OpenCVE, DefectDojo, and the advisory's
public record. The tool links are built here from the page's own browser-facing URLs;
the file holds only DT's source per vulnerability and the component uuid per place.

"Slim an image" (#225 phase 3) is the file's `slimming`: per image, the packages its
containers never loaded, with the findings each one carries (also among the fixes above:
never-loaded is advice, not a reason to hold a finding back). Removing them, or a slimmer
base image, closes those findings for real. Each person sees their teams' images only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

STALE_HOURS = 2.0  # rounds run every 30 minutes: older means dt2dojo isn't running
LONG_TAIL_MAX = 50  # lower-priority fixes listed; the rest are counted


Link = tuple[str, str]


@dataclass
class VulnLinks:
    vuln_id: str
    links: list[Link]


@dataclass
class Place:
    name: str
    url: str  # its Dependency-Track component page, or ""


@dataclass
class FixItem:
    kind: str
    fix: str
    changes: list[str]
    tier: int
    kev: bool
    findings: int
    projects: list[str]
    teams: list[str]
    vulnerabilities: list[str]
    carrier: str = ""  # "update containerd.io ... (may contain the fix)" (#217)
    links: list[Link] = field(default_factory=list)  # where the component is made
    vuln_links: list[VulnLinks] = field(default_factory=list)
    places: list[Place] = field(default_factory=list)


@dataclass
class Unfixed:
    vuln_id: str
    component: str
    version: str
    tier: int
    kev: bool
    why: str
    projects: list[str]
    links: list[Link] = field(default_factory=list)
    tools: list[Link] = field(default_factory=list)


@dataclass
class SlimPackage:
    name: str
    purl: str
    findings: int


@dataclass
class SlimItem:
    image: str
    team: str
    judged: int
    never: int
    findings: int
    packages: list[SlimPackage]
    quiet: list[str]
    url: str = ""  # its Dependency-Track project page, or ""


@dataclass
class View:
    at: str = ""
    age_hours: float | None = None
    tracker_age_days: float | None = None
    urgent: list[FixItem] = field(default_factory=list)
    rest: list[FixItem] = field(default_factory=list)
    rest_more: int = 0
    without_fix: list[Unfixed] = field(default_factory=list)
    waiting: list[tuple[str, int]] = field(default_factory=list)
    slim: list[SlimItem] = field(default_factory=list)
    slim_more: int = 0
    slim_counts: dict[str, int] = field(default_factory=dict)  # judged, unjudged, sampling
    errors: list[str] = field(default_factory=list)

    @property
    def stale(self) -> bool:
        return self.age_hours is not None and self.age_hours > STALE_HOURS


def _int(v: Any) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


def _strs(v: Any) -> list[str]:
    return [str(x) for x in v] if isinstance(v, list) else []


VULN_LINKS_MAX = 10  # vulnerabilities with their tool links per fix; the rest are counted
PLACES_MAX = 20


def _links(v: Any) -> list[Link]:
    """[[label, url], ...] from the file: only absolute http(s) URLs."""
    from vulnflow.purllinks import safe_url

    out: list[Link] = []
    for x in v if isinstance(v, list) else []:
        if isinstance(x, list) and len(x) == 2 and safe_url(str(x[1])):
            out.append((str(x[0]), str(x[1])))
    return out


@dataclass
class Tools:
    """Our own services' links for a vulnerability or a component, from the browser-facing
    URLs in the page's environment."""

    dt: str = ""
    opencve: str = ""
    dojo: str = ""
    triage: bool = False

    @classmethod
    def from_env(cls, env: dict[str, str] | None, triage: bool = False) -> Tools:
        from vulnflow.web import browser_url
        from vulnflow_web.triage_view import dt_ui_url

        env = env or {}
        return cls(
            dt=browser_url(dt_ui_url(env)).rstrip("/"),
            opencve=browser_url(env.get("OPENCVE_URL", "")).rstrip("/"),
            dojo=browser_url(env.get("DD_SITE_URL", "")).rstrip("/"),
            triage=triage,
        )

    def vuln(self, vuln_id: str, source: str) -> list[Link]:
        from vulnflow.purllinks import advisory_link

        out: list[Link] = []
        if not vuln_id:
            return out
        if self.triage:
            out.append(("Triage", f"/triage?q={quote(vuln_id, safe='')}"))
        if self.dt and source:
            out.append(
                (
                    "Dependency-Track",
                    f"{self.dt}/vulnerabilities/{quote(source, safe='')}/{quote(vuln_id, safe='')}",
                )
            )
        cve = vuln_id.upper().removeprefix("DEBIAN-")
        if self.opencve and cve.startswith("CVE-"):
            out.append(("OpenCVE", f"{self.opencve}/cve/{quote(cve, safe='')}"))
        if self.dojo:
            out.append(("DefectDojo", f"{self.dojo}/simple_search?query={quote(vuln_id, safe='')}"))
        public = advisory_link(vuln_id)
        if public:
            out.append(public)
        return out

    def component(self, uuid: str) -> str:
        return f"{self.dt}/components/{quote(uuid, safe='')}" if self.dt and uuid else ""

    def project(self, uuid: str) -> str:
        return f"{self.dt}/projects/{quote(uuid, safe='')}" if self.dt and uuid else ""


SLIM_MAX = 50  # images listed; the rest are counted


def _slimming(
    doc: dict[str, Any], show: set[str], tools: Tools
) -> tuple[list[SlimItem], int, dict[str, int]]:
    """(the viewer's images to slim, how many more, their teams' judged/unjudged/sampling)."""
    slim = doc.get("slimming")
    if not isinstance(slim, dict):
        return [], 0, {}
    items: list[SlimItem] = []
    for i in slim.get("images") or []:
        if not isinstance(i, dict) or str(i.get("team") or "") not in show:
            continue
        packages = [
            SlimPackage(str(x[0]), str(x[1]), _int(x[2]))
            for x in i.get("packages") or []
            if isinstance(x, list) and len(x) == 3
        ]
        items.append(
            SlimItem(
                image=str(i.get("image") or ""),
                team=str(i.get("team") or ""),
                judged=_int(i.get("judged")),
                never=_int(i.get("never")),
                findings=_int(i.get("findings")),
                packages=packages,
                quiet=_strs(i.get("quiet")),
                url=tools.project(str(i.get("project_uuid") or "")),
            )
        )
    counts = {"judged": 0, "unjudged": 0, "sampling": 0}
    per_team = slim.get("counts") if isinstance(slim.get("counts"), dict) else {}
    for t, c in per_team.items():
        if t in show and isinstance(c, dict):
            for k in counts:
                counts[k] += _int(c.get(k))
    return items[:SLIM_MAX], max(0, len(items) - SLIM_MAX), counts


def build(
    doc: dict[str, Any],
    teams: set[str],
    team: str = "",
    now: datetime | None = None,
    tools: Tools | None = None,
) -> View:
    """The page for someone who may see `teams` (narrowed to `team` when set)."""
    tools = tools or Tools()
    show = {team} & teams if team else teams
    now = now or datetime.now(UTC)
    v = View(at=str(doc.get("at") or ""))
    try:
        v.age_hours = (now - datetime.fromisoformat(v.at)).total_seconds() / 3600
    except (TypeError, ValueError):
        v.age_hours = None
    age = doc.get("tracker_age_days")
    v.tracker_age_days = float(age) if isinstance(age, (int, float)) else None
    rest: list[FixItem] = []
    for f in doc.get("fixes") or []:
        if not isinstance(f, dict):
            continue
        per = {t: p for t, p in (f.get("teams") or {}).items() if t in show and isinstance(p, dict)}
        if not per:
            continue
        sources = f.get("sources") if isinstance(f.get("sources"), dict) else {}
        uuids: dict[str, str] = {}
        for p in per.values():
            comps = p.get("components")
            for name, uuid in comps.items() if isinstance(comps, dict) else []:
                uuids.setdefault(str(name), str(uuid))
        item = FixItem(
            kind=str(f.get("kind") or ""),
            fix=str(f.get("fix") or ""),
            changes=_strs(f.get("changes")),
            tier=_int(f.get("tier")),
            kev=bool(f.get("kev")),
            findings=sum(_int(p.get("findings")) for p in per.values()),
            projects=sorted({x for p in per.values() for x in _strs(p.get("projects"))}),
            teams=sorted(per),
            vulnerabilities=_strs(f.get("vulnerabilities")),
            carrier=str(f.get("carrier") or ""),
            links=_links(f.get("links")),
        )
        item.vuln_links = [
            VulnLinks(vid, tools.vuln(vid, str(sources.get(vid) or "")))
            for vid in item.vulnerabilities[:VULN_LINKS_MAX]
        ]
        item.places = [Place(p, tools.component(uuids.get(p, ""))) for p in item.projects[:PLACES_MAX]]
        (v.urgent if f.get("needs_action") else rest).append(item)
    v.rest, v.rest_more = rest[:LONG_TAIL_MAX], max(0, len(rest) - LONG_TAIL_MAX)
    for w in doc.get("without_fix") or []:
        if not isinstance(w, dict):
            continue
        places = [x for t, p in (w.get("teams") or {}).items() if t in show for x in _strs(p)]
        if places:
            v.without_fix.append(
                Unfixed(
                    str(w.get("vuln_id") or ""),
                    str(w.get("component") or ""),
                    str(w.get("version") or ""),
                    _int(w.get("tier")),
                    bool(w.get("kev")),
                    str(w.get("why") or ""),
                    sorted(set(places)),
                    _links(w.get("links")),
                    tools.vuln(str(w.get("vuln_id") or ""), str(w.get("source") or "")),
                )
            )
    for name, per in (doc.get("waiting") or {}).items():
        n = sum(_int(c) for t, c in (per or {}).items() if t in show) if isinstance(per, dict) else 0
        if n:
            v.waiting.append((str(name), n))
    v.slim, v.slim_more, v.slim_counts = _slimming(doc, show, tools)
    v.errors = _strs(doc.get("errors"))[:3]
    return v
