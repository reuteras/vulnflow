"""Daily and weekly email digests (`vulnflow report daily|weekly`).

`./vulnflow.sh report <kind>` runs this and mails the result with the host's own `sendmail`;
`./vulnflow.sh schedule install` sets up the systemd timers in deploy/timers/ that call it.
Nothing here sends mail or talks to Docker: vulnflow.sh passes the receiver's alerts.jsonl in.

Output: Markdown (default), or with --mime a complete multipart/alternative message (the
Markdown as text/plain, an HTML rendering of the same sections as text/html) for
`sendmail -t`. Both renderers work from the same blocks (paragraph, list, table); no
Markdown is parsed. Inline `code` and **bold** are the only marks, and the HTML side
escapes everything before turning those two into tags.

Sections:

    updates    check-updates lines that need action (daily) or all of them (weekly)
    alerts     P1/P2 alerts the receiver logged since the last report of this kind
               (OpenCVE watch path)
    needs action  the fixes that close a P1/P2 or KEV finding and the P1/P2 or KEV
               findings no fix closes; the long tail as counts (#209). The weekly adds
               every fix (#208)
    findings   Dependency-Track findings that are new or gone since the last report of
               this kind (match path). The daily lists new critical/high/KEV ones (those
               waiting for a Debian fix only counted, unless KEV); the weekly lists those,
               counts the rest and the resolved ones, and adds the open totals per team
    patch speed  weekly, per team: age of the oldest applicable fix, projects with nothing
               to apply, KEV findings open and their time to close, what waits upstream
    context    weekly: accepted risks (eol/certified projects, their open P1/P2 and review
               dates; one past its date is flagged), vendor systems (open findings and
               the age of the oldest) and projects without context
    slimming   (#225) counts of sampled images, packages never seen loaded, and findings
               on those packages
    machines   own hosts that stopped pushing SBOMs

Order of the new findings (docs/exposure.md, step 6): internet-facing or exploited (KEV)
first, then those on a `critical` asset, then the rest; by tier inside each. Each listed
finding has its blast radius: how many projects have the same component version open
with that vulnerability, and how many of them are `critical`.

A finding is keyed on team, project name, component name and vulnerability id, not on
the versions: a new image tag or package version that still has the CVE is not "new".
The state (last alert time, the previous findings) is kept per kind in
data/report-state.json, so the weekly compares with last week's run, not yesterday's.
The first run of a kind only records a baseline.

Exit code: 0, or 1 when a section could not be built (the error is in the report).
"""

from __future__ import annotations

import fcntl
import html
import json
import os
import re
import time
from collections import Counter
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .clients import DependencyTrack, DTProject, project_label
from .compliance import AppleReleases, ClientStatus
from .config import AssetContext, Inventory, Machines
from .debauto import MINOR
from .fixes import NO_FIX, UPSTREAM, Fix, Fixes
from .holdback import summary
from .intel import kev_id
from .machines import host_scans, project_name
from .opencbom import Dependencies as PqcDependencies
from .patches import open_findings
from .pqc import CodeCrypto as PqcCode
from .pqc import DeviceCrypto as PqcDevice
from .pqc import HostCrypto as PqcHost
from .pqc import Seen as PqcSeen
from .ranking import VectorCache, rank_finding
from .receiver import NOTIFY_LABELS
from .rules import RULE_TAG
from .textsafe import plain
from .upstreams import Status

RULE_RE = re.compile(re.escape(RULE_TAG) + r"([A-Za-z0-9][A-Za-z0-9._-]*)")

KINDS = ("daily", "weekly", "pqc")
IMPORTANT = ("CRITICAL", "HIGH")
SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNASSIGNED")
LIST_MAX = 40  # listed rows per table/list; the rest is counted


@dataclass
class Para:
    text: str


@dataclass
class Items:
    items: list[str]


@dataclass
class Table:
    header: list[str]
    rows: list[list[str]]


Block = Para | Items | Table


@dataclass
class Section:
    title: str
    blocks: list[Block] = field(default_factory=list)
    notable: bool = False  # something to act on: a quiet daily is not sent without one
    error: bool = False

    def text(self) -> str:
        """All of the section as plain text, for tests and logs."""
        out: list[str] = []
        for b in self.blocks:
            if isinstance(b, Para):
                out.append(b.text)
            elif isinstance(b, Items):
                out += b.items
            else:
                out += [" | ".join(r) for r in b.rows]
        return "\n".join(out)


def code(s: str) -> str:
    return f"`{s.replace('`', '')}`" if s else ""


def _cut_rows(rows: list[list[str]], limit: int = LIST_MAX) -> tuple[list[list[str]], int]:
    return rows[:limit], max(0, len(rows) - limit)


def _table(section: Section, header: list[str], rows: list[list[str]], limit: int = LIST_MAX) -> None:
    shown, more = _cut_rows(rows, limit)
    section.blocks.append(Table(header, shown))
    if more:
        section.blocks.append(Para(f"... and {more} more."))


@dataclass
class OpenFinding:
    team: str
    project: str
    project_version: str
    component: str
    version: str
    vuln_id: str
    severity: str
    tier: int = 0  # 1-4 from ranking.py; 0 = not ranked
    reasons: list[str] = field(default_factory=list)
    component_uuid: str = ""  # for the paths on disk and the Dependency-Track link
    purl: str = ""  # for the fixes section (Debian packages, fix lookups)
    source: str = ""  # the vulnerability's source in DT (its fixed versions)
    exposure: str = ""  # the asset's context when ranked ("" = unknown)
    criticality: str = ""
    attributed: float = 0.0  # when DT first matched it (epoch s; earliest over versions); 0 = ?
    project_uuid: str = ""  # for the image's labels (fixfile,)
    kev: bool = False  # a KEV catalog lists its id or an alias (set when ranked)
    data_error: bool = False  # NVD's record made the match (ranking.py): never shown as KEV

    @property
    def key(self) -> str:
        return "|".join((self.team, self.project, self.component, self.vuln_id))

    def to_json(self) -> dict[str, str]:
        return {
            "pv": self.project_version,
            "v": self.version,
            "sev": self.severity,
        }

    def row(self, kev: bool) -> list[str]:
        where = f"{self.project}@{self.project_version}" if self.project_version else self.project
        return [
            f"**P{self.tier}**" if self.tier else "",
            self.severity.lower(),
            code(self.vuln_id),
            "**KEV**" if kev else "",
            f"{code(self.component)} {self.version}".strip(),
            code(where),
            "; ".join(self.reasons),
        ]


# ---- updates ---------------------------------------------------------------------------


def _status_blocks(st: Status) -> list[Block]:
    head, *rest = st.lines()
    title, _, tail = head.partition(": ")
    blocks: list[Block] = [Para(f"**{title}**: {tail}")]
    if rest:
        blocks.append(Items([" ".join(r.split()) for r in rest]))
    return blocks


def updates_section(statuses: list[Status], *, everything: bool) -> Section:
    s = Section("Upstream updates")
    for st in statuses:
        if st.actionable or st.error:
            s.notable = True
            s.blocks += _status_blocks(st)
        elif everything:
            s.blocks += _status_blocks(st)
    if not s.blocks:
        s.blocks.append(Para("Nothing to do."))
    return s


# ---- alerts ----------------------------------------------------------------------------


def _alert_what(a: dict[str, Any]) -> str:
    """The chat line's description: title (or the description's first sentence for log
    lines from before titles were recorded) and the products it matched."""
    title = " ".join(str(a.get("title") or "").split())
    if not title:
        first = " ".join(str(a.get("description") or "").split()).split(". ")[0]
        title = first if len(first) <= 100 else first[:97].rstrip() + "..."
    products = [str(p) for p in a.get("products") or []]
    return plain(title + (f" ({', '.join(products)})" if products else ""))


def kev_section(lines: Iterable[str], since: str) -> tuple[Section, str]:
    """New KEV entries (CISA, VulnCheck) kev-watch posted after `since` (its kev-new.jsonl), the same
    entries and matches as the chat messages. Notable when one hits something of ours."""
    s = Section("New in KEV")
    newest = since
    rows = []
    matched = False
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            e = json.loads(raw)
        except ValueError:
            continue
        at = str(e.get("seen_at", ""))
        newest = max(newest, at)
        if since and at <= since:
            continue
        findings = e.get("findings") or {}
        follows = [str(t) for t in e.get("follows") or []]
        where = [f"findings in {t}" for t in sorted(findings)] + [f"{t} follows" for t in follows]
        matched = matched or bool(where)
        name = plain(f"{e.get('vendor', '')} {e.get('product', '')}: {e.get('name', '')}")
        rows.append(
            [
                str(e.get("date_added", ""))[:10],
                code(str(e.get("cve", ""))),
                f"{e.get('source') or 'CISA'} KEV",
                name + (" **(ransomware use)**" if e.get("ransomware") else ""),
                ", ".join(where) or "nothing of ours",
            ]
        )
    rows.sort(key=lambda r: r[0], reverse=True)  # newest first,
    rows.sort(key=lambda r: r[4] == "nothing of ours")  # those that hit something on top
    s.notable = matched
    if rows:
        _table(s, ["Added", "CVE", "Catalog", "Vulnerability", "Hits"], rows)
    else:
        s.blocks.append(Para("None."))
    return s, newest


def rule_closures_section(
    lines: Iterable[str], since: str, expired: list[str] | None = None
) -> tuple[Section, str]:
    """Findings the [triage.*] rules closed after `since`, from the ignore ledger
    (data/ignored.jsonl, entries whose comment names `rule triage.<name>`), how many findings
    the round accepted because Debian calls them minor (debauto.MINOR), and rules past
    their review date (notable: they no longer apply and their findings come back)."""
    s = Section("Closed by triage rules")
    newest = since
    count: Counter[tuple[str, str]] = Counter()
    minor = 0
    for raw in lines:
        try:
            e = json.loads(raw)
        except ValueError:
            continue
        at = str(e.get("at", ""))
        m = RULE_RE.search(str(e.get("comment") or ""))
        is_minor = MINOR in str(e.get("comment") or "")
        if e.get("op") != "ignore" or (m is None and not is_minor):
            continue
        newest = max(newest, at)
        if since and at <= since:
            continue
        if m is None:
            minor += 1
            continue
        count[(m.group(1), f"{e.get('component', '')} {e.get('vuln_id', '')}")] += 1
    if expired:
        s.notable = True
        s.blocks.append(
            Para(
                "Past their review date, no longer applied (review them and set a new "
                "`review_by` in machines.toml, or remove them): " + ", ".join(code(r) for r in expired)
            )
        )
    if count:
        rows = [[code(rule), what, str(n)] for (rule, what), n in sorted(count.items())]
        _table(s, ["Rule", "Finding", "Projects"], rows)
    if minor:
        s.blocks.append(Para(f"**{minor}** P3/P4 finding(s) accepted because Debian calls them minor."))
    if not (count or minor or expired):
        s.blocks.append(Para("None."))
    return s, newest


def alerts_section(lines: Iterable[str], since: str, max_tier: int = 2) -> tuple[Section, str]:
    """P1..P<max_tier> alerts received after `since` (ISO 8601; empty = all), one row per
    team and CVE with the highest tier. Returns the section and the newest received_at."""
    s = Section(f"New P1-P{max_tier} alerts from OpenCVE")
    newest = since
    best: dict[tuple[str, str], dict[str, Any]] = {}
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            a = json.loads(raw)
        except ValueError:
            continue
        at = str(a.get("received_at", ""))
        newest = max(newest, at)
        if (since and at <= since) or int(a.get("tier", 9)) > max_tier:
            continue
        if "notify" in a and not a["notify"]:
            continue  # logged only (e.g. a title edit on an old KEV entry); older lines have no key
        k = (str(a.get("team", "")), str(a.get("cve", "")))
        if k not in best or int(a["tier"]) < int(best[k]["tier"]):
            best[k] = a
    rows = []
    for (team, cve), a in sorted(best.items(), key=lambda kv: (kv[1]["tier"], kv[0])):
        epss, cvss = a.get("epss"), a.get("cvss31")
        rows.append(
            [
                f"**{a.get('tier_name', '')}**",
                code(cve),
                _alert_what(a),
                NOTIFY_LABELS.get(str(a.get("notify", "")), str(a.get("notify") or "")),
                team,
                str(cvss) if cvss is not None else "n/a",
                "**KEV**" if a.get("kev") else "",
                f"{epss:.3f}" if isinstance(epss, int | float) else "",
            ]
        )
    s.notable = bool(rows)
    if rows:
        _table(s, ["Tier", "CVE", "What", "Why", "Team", "CVSS", "KEV", "EPSS"], rows)
    else:
        s.blocks.append(Para("None."))
    return s, newest


# ---- findings --------------------------------------------------------------------------


def collect_findings(
    inv: Inventory,
    dt: DependencyTrack,
    errors: list[str],
    kev: Collection[str] | None = None,
    vectors: VectorCache | None = None,
    machines: Machines | None = None,
) -> dict[str, OpenFinding]:
    """Open findings by key; ranked P1-P4 (ranking.py) when `kev` is given."""
    out: dict[str, OpenFinding] = {}
    for team, p, f in open_findings(inv, dt, None, errors):
        comp, vuln = f.get("component") or {}, f.get("vulnerability") or {}
        tier, reasons, exposure, criticality, listed = 0, [], "", "", False
        data_error = False
        if kev is not None:
            listed = bool(kev_id(kev, vuln))
            verdict, _, _ = rank_finding(p, f, inv.rules, kev, vectors, machines)
            tier, reasons = verdict.tier, verdict.reasons
            data_error = verdict.data_error
            exposure, criticality = verdict.exposure, verdict.criticality
        of = OpenFinding(
            team=team,
            project=p.name,
            project_version=p.version,
            component=str(comp.get("name", "")),
            version=str(comp.get("version", "")),
            vuln_id=str(vuln.get("vulnId", "")),
            severity=str(vuln.get("severity") or "UNASSIGNED").upper(),
            tier=tier,
            reasons=reasons,
            component_uuid=str(comp.get("uuid", "")),
            purl=str(comp.get("purl", "")),
            source=str(vuln.get("source", "")),
            exposure=exposure,
            criticality=criticality,
            attributed=_attributed(f),
            project_uuid=p.uuid,
            kev=listed and not data_error,
            data_error=data_error,
        )
        old = out.get(of.key)
        if old is None or 0 < of.tier < (old.tier or 9):
            out[of.key] = of  # the same finding on two versions: keep the higher tier
        if old is not None and old.attributed and (not of.attributed or old.attributed < of.attributed):
            out[of.key].attributed = old.attributed  # ... and the earliest first match
    if vectors is not None:
        vectors.save()
    return out


def _attributed(f: dict[str, Any]) -> float:
    """DT's attribution.attributedOn (epoch ms, when the finding was first matched) in s."""
    try:
        return float((f.get("attribution") or {}).get("attributedOn") or 0) / 1000
    except (TypeError, ValueError):
        return 0.0


@dataclass
class Links:
    """Where the report links to: your own DefectDojo and Dependency-Track UI (the
    browser-facing URLs, DD_SITE_URL and the DT UI); empty = no link."""

    defectdojo: str = ""
    dependency_track: str = ""

    def finding(self, f: OpenFinding, paths: list[str]) -> str:
        """The Where cell: up to three paths on disk, then the links."""
        shown = [code(p) for p in paths[:3]] + ([f"+{len(paths) - 3} more"] if len(paths) > 3 else [])
        links = []
        if self.defectdojo and f.vuln_id:
            q = quote(f.vuln_id, safe="")
            links.append(f"[DefectDojo]({self.defectdojo.rstrip('/')}/simple_search?query={q})")
        if self.dependency_track and f.component_uuid:
            uuid = quote(f.component_uuid, safe="")
            links.append(f"[Dependency-Track]({self.dependency_track.rstrip('/')}/components/{uuid})")
        return " ".join([*shown, *links])


def _sev_rank(sev: str) -> int:
    return SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)


def is_kev(f: OpenFinding, kev: Collection[str]) -> bool:
    """Whether a KEV catalog lists the finding: by an alias too (`kev`, set when ranked);
    never one that only NVD's data error matched."""
    return not f.data_error and (f.kev or f.vuln_id.upper() in kev)


def report_group(f: OpenFinding, kev: Collection[str]) -> int:
    """0: internet-facing or exploited (KEV), 1: on a `critical` asset, 2: the rest."""
    if f.exposure == "internet" or is_kev(f, kev):
        return 0
    return 1 if f.criticality == "critical" else 2


def blast_radius(current: dict[str, OpenFinding]) -> Callable[[OpenFinding], str]:
    """For a finding: how many projects have the same component version open with the same
    vulnerability, and how many of those are `critical` ("3 (1 critical)")."""
    projects: dict[tuple[str, str, str], dict[str, str]] = {}
    for f in current.values():
        projects.setdefault((f.component, f.version, f.vuln_id), {})[f.project] = f.criticality

    def of(f: OpenFinding) -> str:
        crit = projects.get((f.component, f.version, f.vuln_id)) or {f.project: f.criticality}
        n = sum(1 for c in crit.values() if c == "critical")
        return f"{len(crit)}" + (f" ({n} critical)" if n else "")

    return of


def findings_section(
    previous: dict[str, Any] | None,
    current: dict[str, OpenFinding],
    kev: Collection[str],
    *,
    weekly: bool,
    links: Links | None = None,
    paths: Callable[[str], list[str]] | None = None,
    quiet: Collection[str] = (),
    hidden: Collection[str] = (),
    held: dict[str, int] | None = None,
) -> Section:
    """New and gone findings. `quiet` are the keys of findings that wait for Debian (no-fix):
    new ones are counted, not listed, and don't make a quiet daily go out (#209), unless
    they are in KEV. `hidden` are the keys of clients' findings that are neither KEV nor P1
    (#213) and of findings the last round held back (#225, counted by reason in `held`):
    left out, only counted (they still count as open, not as resolved)."""
    s = Section("Dependency-Track findings")
    if previous is None:
        s.blocks.append(
            Para(
                f"First report: baseline of {len(current)} open findings recorded; changes are "
                "listed from the next one."
            )
        )
        return s
    gone = previous.keys() - current.keys()
    if hidden:
        current = {k: f for k, f in current.items() if k not in hidden}
    new = [current[k] for k in current.keys() - previous.keys()]
    # new P1/P2 (threat and asset context, ranking.py), and as before critical/high/KEV
    important = [f for f in new if f.severity in IMPORTANT or is_kev(f, kev) or 0 < f.tier <= 2]
    waiting = [f for f in important if f.key in quiet and not is_kev(f, kev)]
    important = [f for f in important if f not in waiting]
    important.sort(
        key=lambda f: (
            report_group(f, kev),
            f.tier or 9,
            not is_kev(f, kev),
            _sev_rank(f.severity),
            f.team,
            f.vuln_id,
            f.project,
        )
    )
    s.notable = bool(important)
    s.blocks.append(
        Para(
            f"**{len(new)}** new, **{len(gone)}** resolved or suppressed since the last "
            f"{'weekly' if weekly else 'daily'} report; **{len(important)}** new "
            "P1/P2, critical, high or KEV"
            + (f" (and {len(waiting)} that wait for a Debian fix, not listed)." if waiting else ".")
        )
    )
    held = held or {}
    on_clients = len(hidden) - sum(held.values())
    if on_clients > 0:
        s.blocks.append(
            Para(
                f"{on_clients} open findings on clients that are neither KEV nor P1 are left "
                "out of this report: see Clients."
            )
        )
    if held:
        s.blocks.append(
            Para(
                f"{summary(held)}: findings that can't affect us, left out of this report "
                "and DefectDojo, still open in Dependency-Track and checked again every round."
            )
        )
    if important:
        header = ["Tier", "Severity", "CVE", "KEV", "Component", "Project", "Why", "Projects"]
        blast = blast_radius(current)
        rows = [[*f.row(is_kev(f, kev)), blast(f)] for f in important]
        if links is not None or paths is not None:
            header.append("Where")
            shown = important[:LIST_MAX]  # paths only for the rows that are listed
            for f, row in zip(shown, rows, strict=False):
                on_disk = paths(f.component_uuid) if paths and f.component_uuid else []
                row.append((links or Links()).finding(f, on_disk))
        _table(s, header, rows)
    if weekly:
        listed = {f.key for f in important}
        rest = Counter(f.team for f in new if f.key not in listed)
        resolved = Counter(k.split("|", 1)[0] for k in gone)
        per: dict[str, Counter[str]] = {}
        for f in current.values():
            per.setdefault(f.team, Counter())[f.severity] += 1
        teams = sorted(set(per) | set(rest) | set(resolved))
        sevs = [sev for sev in SEVERITY_ORDER if any(c[sev] for c in per.values())]
        s.blocks.append(Para("Per team:"))
        s.blocks.append(
            Table(
                ["Team", "Open", *(x.lower() for x in sevs), "Other new", "Resolved"],
                [
                    [
                        t,
                        str(sum(per.get(t, Counter()).values())),
                        *(str(per.get(t, Counter())[x]) for x in sevs),
                        str(rest[t]),
                        str(resolved[t]),
                    ]
                    for t in teams
                ],
            )
        )
    return s


# ---- fixes (#208) and what needs action (#209) ------------------------------------------

FIXES_MAX = 15  # fixes listed in the report; `vulnflow fixes` lists all
URGENT_MAX = 10  # P1/P2/KEV findings without a fix listed (grouped by vulnerability)


def _fix_rows(groups: list[Fix]) -> list[list[str]]:
    rows = []
    for g in groups[:FIXES_MAX]:
        changes = "; ".join(f"{c} → {v}" for c, v in sorted(g.changes.items()))
        projects = g.projects
        rows.append(
            [
                f"**P{g.tier}**" if g.tier else "",
                "KEV" if g.kev else "",
                str(g.findings),
                code(g.title)
                + (f": {changes}" if changes else "")
                + (f" ({g.carrier})" if g.carrier else ""),
                str(len(projects)) if len(projects) > 1 else projects[0] if projects else "",
                ", ".join(g.teams),
            ]
        )
    return rows


FIX_HEADER = ["Tier", "KEV", "Closes", "Fix", "Projects", "Team"]


def _urgent_rows(rows: list[Any], is_kev: Callable[[Any], bool]) -> list[list[str]]:
    """P1/P2/KEV findings without a fix, one line per vulnerability and component version."""
    by: dict[tuple[str, str, str], list[Any]] = {}
    for r in rows:
        by.setdefault((r.vuln_id, r.component, r.version), []).append(r)

    def order(item: tuple[tuple[str, str, str], list[Any]]) -> tuple[bool, int, str]:
        k, rs = item
        return (not any(is_kev(r) for r in rs), min(r.tier or 9 for r in rs), k[0])

    out = []
    for (vuln, comp, version), rs in sorted(by.items(), key=order)[:URGENT_MAX]:
        tier = min(r.tier or 9 for r in rs)
        projects = sorted({r.project for r in rs})
        out.append(
            [
                f"**P{tier}**" if tier < 9 else "",
                "KEV" if any(is_kev(r) for r in rs) else "",
                code(vuln),
                f"{code(comp)} {version}".strip(),
                str(len(projects)) if len(projects) > 1 else projects[0],
                ", ".join(sorted({r.team for r in rs})),
            ]
        )
    if len(by) > URGENT_MAX:
        out.append(["", "", f"... and {len(by) - URGENT_MAX} more", "", "", ""])
    return out


def needs_action_section(
    fx: Fixes, is_kev: Callable[[Any], bool], tracker_age: float | None = None
) -> Section:
    """The report's first findings section (#209): the fixes that close a P1/P2 or KEV
    finding, and the P1/P2/KEV findings no fix closes (a mitigation or an accepted risk).
    The rest is one line each. Not `notable`: the list is standing, and new P1/P2 findings
    make the report go out on their own."""
    s = Section("Needs action")
    urgent = fx.needs_action()
    unfixed = fx.urgent_without_fix(is_kev)
    other = [g for g in fx.groups if not g.needs_action]
    s.blocks.append(
        Para(
            f"**{len(urgent)}** fix(es) close a P1/P2 or KEV finding; **{len(unfixed)}** "
            "P1/P2 or KEV finding(s) have no fix to apply."
        )
    )
    if urgent:
        s.blocks.append(Table(FIX_HEADER, _fix_rows(urgent)))
        if len(urgent) > FIXES_MAX:
            s.blocks.append(Para(f"... and {len(urgent) - FIXES_MAX} more: `vulnflow fixes`."))
    if unfixed:
        s.blocks.append(Para("No fix to apply (mitigate, or accept the risk with a review date):"))
        s.blocks.append(
            Table(
                ["Tier", "KEV", "Vulnerability", "Component", "Projects", "Team"],
                _urgent_rows(unfixed, is_kev),
            )
        )
    rest = []
    if other:
        closes = sum(g.findings for g in other)
        rest.append(
            f"{closes} finding(s) closed by {len(other)} lower-priority fix(es) (`vulnflow fixes`)"
        )
    debian_urgent = fx.urgent_waiting_for_debian(is_kev)
    rest += [
        f"{n} {name}" + (f" ({debian_urgent} P1/P2)" if name == NO_FIX and debian_urgent else "")
        for name, n in fx.buckets.items()
    ]
    if rest:
        s.blocks.append(Para(f"Of the {fx.total} open findings, the long tail:"))
        s.blocks.append(Items(rest))
    if tracker_age is not None and tracker_age >= 2:
        s.blocks.append(Para(f"Debian tracker data is {int(tracker_age)} days old."))
    if fx.errors:
        s.blocks.append(Para(f"Errors: {'; '.join(fx.errors[:3])[:300]}"))
    return s


def fixes_section(fx: Fixes, tracker_age: float | None = None) -> Section:
    """Every fix and what it closes (the weekly report, after "Needs action"): the open
    findings come down to these actions, the rest is counted as waiting. Not `notable`."""
    s = Section("Fixes")
    listed = sum(g.findings for g in fx.groups)
    s.blocks.append(
        Para(
            f"**{len(fx.groups)}** fix(es) close **{listed}** of {fx.total} open findings; "
            f"{fx.total - listed} have nothing to do yet. `vulnflow fixes` lists them all."
        )
    )
    rows = _fix_rows(fx.groups)
    if rows:
        s.blocks.append(Table(FIX_HEADER, rows))
        if len(fx.groups) > FIXES_MAX:
            s.blocks.append(Para(f"... and {len(fx.groups) - FIXES_MAX} more."))
    if fx.buckets:
        s.blocks.append(Items([f"{n} {name}" for name, n in fx.buckets.items()]))
    if tracker_age is not None and tracker_age >= 2:
        s.blocks.append(Para(f"Debian tracker data is {int(tracker_age)} days old."))
    if fx.errors:
        s.blocks.append(Para(f"Errors: {'; '.join(fx.errors[:3])[:300]}"))
    return s


# ---- patch speed (#209) ------------------------------------------------------------------

KEV_WINDOW_DAYS = 90  # KEV findings closed this long ago still count in the time-to-close


def _day(s: str) -> date | None:
    try:
        return date.fromisoformat(s)
    except (TypeError, ValueError):
        return None


def update_cadence(
    old: dict[str, Any] | None,
    fx: Fixes,
    current: dict[str, OpenFinding],
    kev: Collection[str],
    today: date,
) -> dict[str, Any]:
    """The first-seen dates the patch-speed table needs, kept in report-state.json under
    `cadence` (shared by the daily and the weekly report). A fix is keyed on what it changes
    (`Fix.key`), so a newer fix version for the same package keeps its age; a KEV finding on
    the finding key. A KEV finding that is gone (fixed, or closed in triage) moves to
    `kev_closed` with the days it was open; those older than KEV_WINDOW_DAYS are dropped.
    Only call this with a complete list of findings: a partial one would close everything
    it missed. When some fix lookups failed (`fx.errors`), fixes it didn't see are kept, not
    dropped, so their ages don't restart."""
    old = old or {}
    day = today.isoformat()
    fixes_old = old.get("fixes") or {}
    fixes = {g.key: str(fixes_old.get(g.key) or day) for g in fx.groups if g.key}
    if fx.errors:
        fixes = {**fixes_old, **fixes}
    kev_old: dict[str, str] = dict(old.get("kev_open") or {})
    kev_open = {k: str(kev_old.get(k) or day) for k, f in current.items() if is_kev(f, kev)}
    closed = [
        c
        for c in old.get("kev_closed") or []
        if isinstance(c, list)
        and len(c) == 3
        and (_day(c[2]) or today).toordinal() > today.toordinal() - KEV_WINDOW_DAYS
    ]
    for k, first in kev_old.items():
        if k not in kev_open:
            start = _day(first) or today
            closed.append([k.split("|", 1)[0], (today - start).days, day])
    return {
        "since": str(old.get("since") or day),
        "fixes": fixes,
        "kev_open": kev_open,
        "kev_closed": closed,
    }


def cadence_section(
    cadence: dict[str, Any],
    fx: Fixes,
    current: dict[str, OpenFinding],
    today: date,
) -> Section:
    """Weekly, per team: how far behind the fixes we could apply are, instead of a count of
    findings. Oldest open fix, the hosts and images with nothing left to apply (of those
    with open findings), KEV findings open and their time to close, and what waits for
    somebody else's fix (Debian no-fix, no fixed version recorded, Go pseudo-versions)."""
    s = Section("Patch speed")

    def age(first: str) -> int:
        return (today - (_day(first) or today)).days

    fix_age: dict[str, int] = {}
    pending: dict[str, set[str]] = {}
    for g in fx.groups:
        for r in g.rows:
            pending.setdefault(r.team, set()).add(r.project)
        days = age(str((cadence.get("fixes") or {}).get(g.key, "")))
        for t in g.teams:
            fix_age[t] = max(fix_age.get(t, 0), days)
    projects: dict[str, set[str]] = {}
    for f in current.values():
        projects.setdefault(f.team, set()).add(f.project)
    kev_open: dict[str, list[int]] = {}
    for k, first in (cadence.get("kev_open") or {}).items():
        kev_open.setdefault(k.split("|", 1)[0], []).append(age(first))
    kev_closed: dict[str, list[int]] = {}
    for team, days, _ in cadence.get("kev_closed") or []:
        kev_closed.setdefault(str(team), []).append(int(days))
    waiting: dict[str, Counter[str]] = {}
    for name in UPSTREAM:
        for r in fx.waiting.get(name, []):
            waiting.setdefault(r.team, Counter())[name] += 1

    def closed(days: list[int]) -> str:
        if not days:
            return "-"
        d = sorted(days)
        return f"{len(d)}: median {d[len(d) // 2]} d, max {d[-1]} d"

    teams = sorted(set(projects) | set(kev_closed) | set(kev_open))
    rows = [
        [
            t,
            f"{fix_age[t]} d" if t in fix_age else "none",
            f"{len(projects.get(t, set()) - pending.get(t, set()))} of {len(projects.get(t, set()))}",
            f"{len(kev_open[t])} (oldest {max(kev_open[t])} d)" if t in kev_open else "0",
            closed(kev_closed.get(t, [])),
            *(str(waiting.get(t, Counter())[name]) for name in UPSTREAM),
        ]
        for t in teams
    ]
    s.blocks.append(
        Para(
            f"Days count from when a report first saw the fix or the KEV finding "
            f"(since {cadence.get('since', today.isoformat())}). Nothing to apply: projects "
            "with open findings none of which a fix closes."
        )
    )
    if rows:
        s.blocks.append(
            Table(
                [
                    "Team",
                    "Oldest open fix",
                    "Nothing to apply",
                    "KEV open",
                    f"KEV closed ({KEV_WINDOW_DAYS} d)",
                    "Waiting: Debian",
                    "No fix recorded",
                    "Go pseudo-version",
                    "Waiting: upstream release",
                ],
                rows,
            )
        )
    return s


# ---- context ---------------------------------------------------------------------------


def accepted_risks_section(
    flagged: list[tuple[str, DTProject, AssetContext]],
    current: dict[str, OpenFinding],
    today: date,
) -> Section:
    """eol/certified projects: accepted risks, their open findings and review dates. One
    whose `review` date has passed is flagged (and makes the report notable)."""
    s = Section("Accepted risks (eol, certified)")
    if not flagged:
        s.blocks.append(Para("No project is marked `eol` or `certified` in machines.toml."))
        return s
    hot: Counter[str] = Counter()
    total: Counter[str] = Counter()
    for f in current.values():
        total[f.project] += 1
        if 0 < f.tier <= 2:
            hot[f.project] += 1
    rows: list[tuple[tuple[int, int, str], list[str]]] = []
    overdue = 0
    for team, p, ctx in flagged:
        flag = ", ".join(x for x, on in (("eol", ctx.eol), ("certified", ctx.certified)) if on)
        if not ctx.review:
            review, rank = "none set", 1
        elif ctx.review < today.isoformat():
            review, rank = f"**overdue** ({ctx.review})", 0
            overdue += 1
        else:
            review, rank = ctx.review, 2
        label = project_label(p.name, p.version)
        row = [code(label), team, flag, review, str(hot[p.name]), str(total[p.name])]
        rows.append(((rank, -hot[p.name], label), row))
    s.notable = bool(overdue)
    s.blocks.append(
        Para(
            f"**{len(flagged)}** project(s) can't simply be patched; **{overdue}** past their "
            "review date. Set `review = YYYY-MM-DD` next to `eol`/`certified` in machines.toml."
        )
    )
    _table(
        s,
        ["Project", "Team", "Flag", "Review", "Open P1/P2", "Open"],
        [r for _, r in sorted(rows, key=lambda x: x[0])],
    )
    return s


def vendor_section(
    vendors: list[tuple[str, DTProject, AssetContext]],
    current: dict[str, OpenFinding],
    now: float,
) -> Section:
    """Appliances and vendor systems (`vendor`; every imported device): open findings and
    how long the oldest has waited for the vendor's fix."""
    s = Section("Vendor systems")
    if not vendors:
        s.blocks.append(
            Para("No project is marked `vendor` (machines.toml) or comes from the device list.")
        )
        return s
    by_project: dict[str, list[OpenFinding]] = {}
    for f in current.values():
        by_project.setdefault(f.project, []).append(f)
    rows: list[tuple[tuple[int, float, str], list[str]]] = []
    waiting = 0
    for team, p, _ctx in vendors:
        mine = by_project.get(p.name, [])
        hot = sum(1 for f in mine if 0 < f.tier <= 2)
        dated = [f for f in mine if f.attributed]
        oldest = min(dated, key=lambda f: f.attributed) if dated else None
        days = (now - oldest.attributed) / 86400 if oldest else 0.0
        age = f"{days:.0f} days ({code(oldest.vuln_id)})" if oldest else "-"
        waiting += bool(mine)
        label = project_label(p.name, p.version)
        rows.append(((-hot, -days, label), [code(label), team, str(hot), str(len(mine)), age]))
    s.blocks.append(
        Para(
            f"**{len(vendors)}** vendor system(s), **{waiting}** with open findings. The oldest "
            "open finding shows how long the vendor's fix has been awaited."
        )
    )
    _table(
        s,
        ["Project", "Team", "Open P1/P2", "Open", "Oldest open"],
        [r for _, r in sorted(rows, key=lambda x: x[0])],
    )
    return s


def unknown_context_section(unknown: list[str]) -> Section:
    """Active projects machines.toml gives no context: ranked without exposure/criticality."""
    s = Section("Projects without context")
    if not unknown:
        s.blocks.append(Para("Every active project has exposure or criticality set."))
        return s
    s.blocks.append(
        Para(
            f"**{len(unknown)}** active project(s) have no exposure or criticality in "
            "machines.toml, so their findings are ranked without asset context. "
            "`python3 -m vulnflow context --toml` prints entries to fill in."
        )
    )
    shown = sorted(unknown)[:LIST_MAX]
    s.blocks.append(Items([code(x) for x in shown]))
    if len(unknown) > LIST_MAX:
        s.blocks.append(Para(f"... and {len(unknown) - LIST_MAX} more."))
    return s


# ---- machines --------------------------------------------------------------------------


def machines_section(
    machines: Machines, pushes: dict[str, float], stale_days: float, now: float | None = None
) -> Section:
    now = time.time() if now is None else now
    s = Section(f"Hosts that stopped pushing (more than {stale_days:g} days)")
    rows = []
    for m in sorted(machines.hosts.values(), key=lambda m: (m.group, m.name)):
        if not host_scans(m):
            continue
        seen = pushes.get(project_name(m))
        if seen is None:
            rows.append([code(m.name), m.team, "never"])
        elif (now - seen) / 86400 > stale_days:
            rows.append([code(m.name), m.team, f"{(now - seen) / 86400:.1f} days ago"])
    s.notable = bool(rows)
    if rows:
        _table(s, ["Host", "Team", "Last push"], rows)
    else:
        s.blocks.append(Para("None."))
    return s


# ---- slimming (#225 phase 3) ----------------------------------------------------------


def slimming_section(images: dict[str, dict[str, Any]], today: date) -> Section:
    """Summarize image slimming candidates for the SOC digest."""
    from .holdback import NOT_LOADED_DAYS, slimming

    s = Section(f"Slimming: packages the containers never loaded ({NOT_LOADED_DAYS}+ days)")
    slim = slimming(images, today)
    s.blocks.append(
        Para(
            f"{slim.judged} image(s) judged: {slim.never} package(s) never loaded, {slim.findings} "
            f"finding(s) on them. Not judged: {slim.unjudged} (a healthcheck that "
            f"runs another program, or rootless podman); still sampling: {slim.sampling}."
        )
    )
    return s


# ---- clients (#213) --------------------------------------------------------------------

APPLE_STALE_DAYS = 2  # Apple's list older than this is mentioned


def clients_section(
    statuses: list[ClientStatus], apple: AppleReleases, hidden: int, now: float | None = None
) -> Section:
    """Patch compliance of the clients: OS against Apple's newest release of its line,
    Homebrew packages out of date, last upload."""
    now = time.time() if now is None else now
    s = Section("Clients: patch compliance")
    rows = []
    for c in statuses:
        brew = "?" if c.outdated is None else str(c.outdated)
        seen = "never" if c.last_push_days is None else f"{c.last_push_days:.1f} days ago"
        rows.append([code(c.host), c.team, c.os or "-", c.os_state, brew, seen])
    behind = [c for c in statuses if not c.compliant]
    s.notable = any(c.os_state.startswith(("behind", "unsupported")) for c in statuses)
    s.blocks.append(
        Para(
            f"**{len(statuses) - len(behind)}** of {len(statuses)} clients are up to date "
            "(macOS at the newest release of its line, nothing outdated in Homebrew)."
        )
    )
    _table(s, ["Client", "Team", "OS", "OS state", "Brew outdated", "Last upload"], rows)
    lists = [f"{code(c.host)}: {c.outdated_list}" for c in statuses if c.outdated and c.outdated_list]
    if lists:
        s.blocks.append(Para("Out of date in Homebrew (installed -> latest):"))
        s.blocks.append(Items([x if len(x) <= 400 else x[:397] + "..." for x in lists]))
    age = apple.age_days(now)
    if age is None:
        s.blocks.append(Para(f"Apple's list of current versions could not be fetched: {apple.error}"))
    elif apple.error and age >= APPLE_STALE_DAYS:
        s.blocks.append(Para(f"Apple's list of current versions is {age:.0f} days old: {apple.error}"))
    if hidden:
        s.blocks.append(
            Para(
                f"{hidden} findings on clients that are neither KEV nor P1 are left out of the "
                "other sections and DefectDojo; `vulnflow priorities --all`, `vulnflow where` "
                "and Dependency-Track still list them."
            )
        )
    return s


# ---- post-quantum readiness (#226) -----------------------------------------------------


PQC_LIST_MAX = 500  # the PQC report's own list: its readers plan from it


def pqc_counts(
    hosts: list[PqcHost], code: list[PqcCode], devices: list[PqcDevice]
) -> dict[str, list[int]]:
    """[good, of] per measure, for the trend (pqc_state) and the sections' totals."""
    tls = [t for h in hosts for t in h.tls]
    certs = [c for h in hosts for c in h.certs]
    return {
        "sshd": [sum(1 for h in hosts if h.ssh_pq), sum(1 for h in hosts if h.sshd)],
        "ssh_client": [sum(1 for h in hosts if h.client_pq), sum(1 for h in hosts if h.client)],
        "tls": [sum(1 for t in tls if t.pq == "yes"), len(tls)],
        "certs": [sum(1 for c in certs if c.pq), len(certs)],
        "code": [sum(1 for c in code if not c.of("vulnerable")), len(code)],
        "devices": [sum(1 for d in devices if not d.of("vulnerable")), len(devices)],
    }


def pqc_state(
    seen: list[PqcSeen],
    today: date,
    hosts: list[PqcHost] | None = None,
    code: list[PqcCode] | None = None,
    devices: list[PqcDevice] | None = None,
) -> dict[str, Any]:
    """What the next PQC report compares with: the libraries, and (#226) per host, code and
    device measure how many are post-quantum (or free of quantum-vulnerable algorithms)."""
    state: dict[str, Any] = {
        "date": today.isoformat(),
        "ready": sum(1 for r in seen if r.ready),
        "total": len(seen),
    }
    if hosts is not None or code is not None or devices is not None:
        state["facts"] = pqc_counts(hosts or [], code or [], devices or [])
    return state


def pqc_trend(previous: dict[str, Any] | None, key: str, now: list[int], noun: str = "") -> str:
    """The sentence " Last report (<date>): 3 of 9 (+1 now)." for one measure
    (pqc_counts), or "" when the last PQC report didn't record it."""
    previous = previous or {}
    facts = previous.get("facts")
    before = facts.get(key) if isinstance(facts, dict) else None
    if not (isinstance(before, list) and len(before) == 2 and all(isinstance(x, int) for x in before)):
        return ""
    when = previous.get("date") or "?"
    return f" Last report ({when}): {before[0]} of {before[1]}{noun} ({now[0] - before[0]:+d} now)."


def pqc_section(
    seen: list[PqcSeen], *, full: bool = False, previous: dict[str, Any] | None = None
) -> Section:
    """Per team and crypto library: projects whose oldest copy offers a post-quantum hybrid
    key exchange by default, those not yet, then the projects not yet. Planning, not an
    alarm: never notable. `full` is the PQC report for whoever runs the migration: the rules
    with their sources, the change since the last PQC report (`previous`, from
    `pqc_state`) and every project not yet ready, up to PQC_LIST_MAX."""
    from .pqc import BY_KEY, LIBRARIES, needs
    from .pqc import summary as pqc_summary

    s = Section("Post-quantum readiness of crypto libraries")
    rules = "; ".join(f"{lib.label} {needs(lib)}" for lib in LIBRARIES)
    s.blocks.append(
        Para(
            "From the SBOMs: whether the oldest copy of a library in a host or image offers a "
            f"post-quantum hybrid key exchange by default ({rules}). What it can do, not what "
            "it is configured to use. `python3 -m vulnflow pqc` lists every project."
        )
    )
    if full:
        _table(
            s,
            ["Library", "PQ by default from", "What it brings", "Source"],
            [[lib.label, needs(lib), lib.brings, lib.source] for lib in LIBRARIES],
        )
    if not seen:
        s.blocks.append(Para("No crypto library found in the teams' active projects."))
        return s
    counts = pqc_summary(seen)
    ready = sum(c[2] for c in counts)
    line = f"**{ready}** of {len(seen)} library copies (one per project) are ready."
    if previous and previous.get("date"):
        before, total = int(previous.get("ready") or 0), int(previous.get("total") or 0)
        line += f" Last report ({previous['date']}): {before} of {total} ({ready - before:+d} ready)."
    s.blocks.append(Para(line))
    _table(
        s,
        ["Team", "Library", "Ready", "Not yet", "Unknown version"],
        [[t, BY_KEY[lib].label, str(ok), str(no), str(unk)] for t, lib, ok, no, unk in counts],
    )
    rows = [
        [r.team, code(project_label(r.project, r.project_version)),
         BY_KEY[r.library].label, code(r.version), needs(BY_KEY[r.library])]
        for r in seen
        if r.ready is False
    ]  # fmt: skip
    if rows:
        s.blocks.append(Para("Not yet (the oldest copy in the project):"))
        _table(
            s,
            ["Team", "Project", "Library", "Oldest", "Needs"],
            rows,
            PQC_LIST_MAX if full else LIST_MAX,
        )
    if full:
        unknown = [
            [r.team, code(project_label(r.project, r.project_version)),
             BY_KEY[r.library].label, code(r.version or "(none)")]
            for r in seen
            if r.ready is None
        ]  # fmt: skip
        if unknown:
            s.blocks.append(Para("Version not readable from the SBOM (check by hand):"))
            _table(s, ["Team", "Project", "Library", "Version"], unknown, PQC_LIST_MAX)
    return s


def pqc_hosts_section(hosts: list[PqcHost], previous: dict[str, Any] | None = None) -> Section:
    """`report pqc`'s host crypto facts (#226 step 2): per agent host with crypto = true, the
    sshd's key exchange, the SSH client's, its host keys and its certificates. Hosts
    without a PQ key exchange first. Never notable."""
    from .pqc import client_state, ssh_state

    s = Section("Host crypto facts")
    s.blocks.append(
        Para(
            "From the agents of hosts with `crypto = true` in machines.toml: what the sshd "
            "offers and holds, what the SSH client offers (`ssh -G`, the agent's user), and "
            "the certificates in the host's `cert_dirs`, and with `tls_ports` which key exchange "
            "its TLS listeners on 127.0.0.1 negotiate. RSA, EC and Ed25519 keys are "
            "quantum-vulnerable; key exchange matters first (harvest now, decrypt later), "
            "so the most exposed hosts (machines.toml's `exposure`) with a classical key "
            "exchange come first."
        )
    )
    if not hosts:
        s.blocks.append(Para("No host reports crypto facts yet."))
        return s
    n = pqc_counts(hosts, [], [])
    line = (
        f"**{n['sshd'][0]}** of {n['sshd'][1]} sshd offer a post-quantum hybrid key exchange."
        f"{pqc_trend(previous, 'sshd', n['sshd'])} **{n['ssh_client'][0]}** of "
        f"{n['ssh_client'][1]} SSH clients do.{pqc_trend(previous, 'ssh_client', n['ssh_client'])}"
    )
    if n["tls"][1]:
        line += f" **{n['tls'][0]}** of {n['tls'][1]} TLS listeners negotiate one."
        line += pqc_trend(previous, "tls", n["tls"])
    classical = n["certs"][1] - n["certs"][0]
    line += f" {classical} of {n['certs'][1]} certificates have a classical public key."
    s.blocks.append(Para(line))
    rows = []
    for h in hosts:
        expiries = sorted(c.not_after for c in h.certs if c.not_after)
        certs_cell = str(len(h.certs)) + (f" (next expiry {expiries[0][:10]})" if expiries else "")
        label = code(project_label(h.project, h.project_version))
        keys = ", ".join(h.host_keys) or "-"
        tls = ", ".join(t.label for t in h.tls) or "-"
        rows.append(
            [h.team, label, h.exposure or "-", ssh_state(h), client_state(h), tls, keys, certs_cell]
        )
    head = ["Team", "Host", "Exposure", "sshd key exchange", "SSH client", "TLS", "Host keys"]
    head.append("Certificates")
    _table(s, head, rows, PQC_LIST_MAX)
    return s


def pqc_code_section(projects: list[PqcCode], previous: dict[str, Any] | None = None) -> Section:
    """`report pqc`'s crypto in code (#226 step 3): per project the algorithms cdxgen found
    (CBOM=true in the Forgejo workflow), quantum-vulnerable first. A hint; never notable."""
    s = Section("Crypto in code")
    s.blocks.append(
        Para(
            "From cdxgen in the repositories' SBOM workflow (`CBOM=true`): the algorithms the "
            "code calls. A hint, not an inventory: in our tests cdxgen 13.12.0 found them in JS/TS only."
        )
    )
    if not projects:
        s.blocks.append(Para("No project reports crypto in its code yet."))
        return s
    vulnerable = sum(1 for c in projects if c.of("vulnerable"))
    n = pqc_counts([], projects, [])["code"]
    s.blocks.append(
        Para(
            f"**{vulnerable}** of {len(projects)} projects use quantum-vulnerable algorithms."
            + pqc_trend(previous, "code", n, " free of them")
        )
    )
    rows = [
        [c.team, code(project_label(c.project, c.project_version)), c.exposure or "-",
         ", ".join(c.of("vulnerable")) or "-", ", ".join(c.of("pq")) or "-", str(len(c.of("other")))]
        for c in projects
    ]  # fmt: skip
    head = ["Team", "Project", "Exposure", "Quantum-vulnerable", "Post-quantum", "Other"]
    _table(s, head, rows, PQC_LIST_MAX)
    return s


def pqc_dependencies_section(deps: PqcDependencies) -> Section:
    """`report pqc`'s crypto in dependencies (opencbom.py, only with VULNFLOW_OPENCBOM=1):
    per package the public-key algorithms its source refers to, those with nothing
    post-quantum first. Never notable."""
    from .opencbom import (
        ATTRIBUTION,
        SITE,
        counts_line,
        coverage_line,
        pq_label,
        short,
        versions_label,
    )

    s = Section("Crypto in dependencies")
    s.blocks.append(
        Para(
            f"From opencbom's scans of published packages ({ATTRIBUTION}, {SITE}; data of "
            f"{deps.as_of or '?'}), matched here against the SBOMs. A hint of where to look: the "
            "package's source refers to the algorithm, not that your code uses it, and a package "
            "that isn't listed can still use crypto."
        )
    )
    if deps.problem:
        s.blocks.append(Para(f"The data may be old or incomplete: {deps.problem}."))
    if deps.coverage:
        s.blocks.append(
            Items(
                [
                    f"{coverage_line(t, n)}. {counts_line([d for d in deps.packages if d.team == t])}."
                    for t, n in sorted(deps.coverage.items())
                ]
            )
        )
    if not deps.packages:
        s.blocks.append(Para("No package with public-key crypto found."))
        return s
    s.blocks.append(
        Para(
            "First the packages with nothing post-quantum: they need a replacement or an upstream "
            "change. Then those that have it, where an upgrade or a setting may be enough."
        )
    )
    rows = [
        [d.team, code(d.package), versions_label(d.versions), d.exposure or "-",
         short(d.vulnerable) or "-", pq_label(d.pq, d.without_pq) or "-", str(len(d.projects))]
        for d in deps.packages
    ]  # fmt: skip
    head = ["Team", "Package", "Versions", "Exposure", "Quantum-vulnerable", "Post-quantum", "Projects"]
    _table(s, head, rows, PQC_LIST_MAX)
    return s


def pqc_devices_section(devices: list[PqcDevice], previous: dict[str, Any] | None = None) -> Section:
    """`report pqc`'s network devices (#226 step 5): the device list's hand-entered `crypto`
    column, quantum-vulnerable first. Never notable."""
    s = Section("Device crypto")
    s.blocks.append(
        Para(
            "From the device list's optional `crypto` column (devices.csv, entered by hand: "
            "nothing scans a network device): the key exchange, certificate keys and groups "
            "each device uses."
        )
    )
    if not devices:
        s.blocks.append(Para("No device lists its crypto yet."))
        return s
    vulnerable = sum(1 for d in devices if d.of("vulnerable"))
    pq = sum(1 for d in devices if d.of("pq"))
    s.blocks.append(
        Para(
            f"**{vulnerable}** of {len(devices)} devices use quantum-vulnerable algorithms; "
            f"{pq} use a post-quantum one."
            + pqc_trend(previous, "devices", pqc_counts([], [], devices)["devices"], " free of them")
        )
    )
    rows = [
        [d.team, code(project_label(d.project, d.project_version)), d.exposure or "-"]
        + [", ".join(d.of(cls)) or "-" for cls in ("vulnerable", "pq", "other")]
        for d in devices
    ]
    head = ["Team", "Device", "Exposure", "Quantum-vulnerable", "Post-quantum", "Other"]
    _table(s, head, rows, PQC_LIST_MAX)
    return s


# ---- state -----------------------------------------------------------------------------


def load_state(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(state, f, separators=(",", ":"))
    tmp.replace(path)


def update_state(path: Path, changes: dict[str, Any]) -> None:
    """Set the entries a report changed. The daily, weekly and pqc reports share the file and
    can run at the same time (persistent timers all fire at boot): under a lock, read the
    file again and change only `changes`, so no report writes back another's entries as it
    found them."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path.with_suffix(".lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    with os.fdopen(fd, "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)  # released when the file closes
        state = load_state(path)
        state.update(changes)
        save_state(path, state)


def error_section(title: str, message: str) -> Section:
    return Section(title, [Para(message)], notable=True, error=True)


# ---- output ----------------------------------------------------------------------------


def _title(kind: str, now: datetime) -> str:
    return f"vulnflow {kind} report, {now:%Y-%m-%d %H:%M} UTC"


def _md_cell(s: str) -> str:
    return s.replace("|", "\\|") or " "


def render_markdown(
    kind: str, sections: list[Section], now: datetime | None = None, heading: str = ""
) -> str:
    now = now or datetime.now(UTC)
    out = [f"# {heading or _title(kind, now)}", ""]
    for s in sections:
        out += [f"## {s.title}{' (ERROR)' if s.error else ''}", ""]
        for b in s.blocks:
            if isinstance(b, Para):
                out += [b.text, ""]
            elif isinstance(b, Items):
                out += [f"- {i}" for i in b.items] + [""]
            else:
                out.append("| " + " | ".join(b.header) + " |")
                out.append("|" + "|".join(" --- " for _ in b.header) + "|")
                out += ["| " + " | ".join(_md_cell(c) for c in r) + " |" for r in b.rows]
                out.append("")
    return "\n".join(out).rstrip() + "\n"


_CODE = re.compile(r"`([^`]+)`")
# [text](url), only http(s): links to your own DefectDojo and Dependency-Track
_LINK = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)\)")
_BOLD = re.compile(r"\*\*(.+?)\*\*")
_TD = 'style="border:1px solid #ccc;padding:3px 8px;text-align:left;vertical-align:top"'
_CODE_STYLE = 'style="font-family:Menlo,Consolas,monospace;font-size:90%"'


def _inline(s: str) -> str:
    """Escape, then turn the two marks this module writes into tags."""
    t = html.escape(s, quote=False)
    t = _LINK.sub(lambda m: f'<a href="{html.escape(m.group(2), quote=True)}">{m.group(1)}</a>', t)
    t = _CODE.sub(lambda m: f"<code {_CODE_STYLE}>{m.group(1)}</code>", t)
    return _BOLD.sub(r"<strong>\1</strong>", t)


def render_html(
    kind: str, sections: list[Section], now: datetime | None = None, heading: str = ""
) -> str:
    """The same report as HTML for mail clients: inline styles only (many clients drop
    <style>), no images, and links only where vulnflow wrote them: outside text (CVE
    titles, KEV names, feed items) goes through textsafe.plain, which breaks link syntax."""
    now = now or datetime.now(UTC)
    title = heading or _title(kind, now)
    out = [
        '<!doctype html><html><head><meta charset="utf-8">',
        f"<title>{html.escape(title)}</title></head>",
        '<body style="font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif;'
        'font-size:14px;line-height:1.4;color:#222">',
        f'<h1 style="font-size:20px">{html.escape(title)}</h1>',
    ]
    for s in sections:
        color = "#b00020" if s.error else "#222"
        err = " (ERROR)" if s.error else ""
        out.append(
            f'<h2 style="font-size:16px;margin-top:20px;color:{color}">{html.escape(s.title)}{err}</h2>'
        )
        for b in s.blocks:
            if isinstance(b, Para):
                out.append(f"<p>{_inline(b.text)}</p>")
            elif isinstance(b, Items):
                out.append("<ul>" + "".join(f"<li>{_inline(i)}</li>" for i in b.items) + "</ul>")
            else:
                out.append('<table style="border-collapse:collapse">')
                out.append(
                    "<tr>" + "".join(f"<th {_TD}>{html.escape(h)}</th>" for h in b.header) + "</tr>"
                )
                for r in b.rows:
                    out.append("<tr>" + "".join(f"<td {_TD}>{_inline(c)}</td>" for c in r) + "</tr>")
                out.append("</table>")
    out.append("</body></html>")
    return "\n".join(out) + "\n"


def subject(kind: str, host: str, sections: list[Section]) -> str:
    s = f"vulnflow {kind} report ({host})"
    if any(x.error for x in sections):
        return s + ": errors"
    if any(x.notable for x in sections):
        return s + ": action needed"
    return s


def mime_message(
    kind: str,
    sections: list[Section],
    to: str,
    host: str,
    now: datetime | None = None,
    heading: str = "",
    subject_line: str = "",
) -> EmailMessage:
    now = now or datetime.now(UTC)
    msg = EmailMessage()
    msg["To"] = to
    msg["Subject"] = subject_line or subject(kind, host, sections)
    msg["Date"] = formatdate(now.timestamp(), localtime=True)
    msg["Message-ID"] = make_msgid("vulnflow")
    msg.set_content(render_markdown(kind, sections, now, heading))
    msg.add_alternative(render_html(kind, sections, now, heading), subtype="html")
    return msg
