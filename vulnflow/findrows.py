"""Open Dependency-Track findings as rows, and a person's decision on them.

Shared by the terminal UI (`vulnflow tui`) and the start page's triage view (#198), which
runs in its own image without curses. A decision is written by `triage.apply_ignores`
(the TUI with the admin login, the start page's queue by dt2dojo with the maintenance
key), with the comment `ignore_item` builds, so `prune` and `unignore` read them alike.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from datetime import date

from .clients import DependencyTrack
from .config import Inventory, Machines
from .intel import kev_id, kev_source
from .patches import open_findings
from .ranking import VectorCache, rank_finding
from .triage import ACCEPT_RESPONSES, IgnoreItem

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNASSIGNED")
JUSTIFICATIONS = (  # Dependency-Track 5.2.2 AnalysisJustification
    "CODE_NOT_PRESENT",
    "CODE_NOT_REACHABLE",
    "REQUIRES_CONFIGURATION",
    "REQUIRES_DEPENDENCY",
    "REQUIRES_ENVIRONMENT",
    "PROTECTED_BY_COMPILER",
    "PROTECTED_AT_RUNTIME",
    "PROTECTED_AT_PERIMETER",
    "PROTECTED_BY_MITIGATING_CONTROL",
)


@dataclass
class FindingRow:
    team: str
    project: str
    project_version: str
    project_uuid: str
    component: str
    version: str
    component_uuid: str
    vuln_id: str
    vuln_uuid: str
    severity: str
    source: str = ""
    description: str = ""
    purl: str = ""
    kev: bool = False
    kev_source: str = ""  # CISA or VulnCheck, when kev
    tier: int = 0  # 1-4 from ranking.py (threat and asset context); 0 = not ranked
    reasons: list[str] = field(default_factory=list)

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.project_uuid, self.component_uuid, self.vuln_uuid)

    @property
    def where(self) -> str:
        return f"{self.project}@{self.project_version}" if self.project_version else self.project


def load_findings(
    inv: Inventory,
    dt: DependencyTrack,
    kev: Collection[str],
    errors: list[str],
    vectors: VectorCache | None = None,
    machines: Machines | None = None,
) -> list[FindingRow]:
    rows = []
    for team, p, f in open_findings(inv, dt, None, errors):
        c, v = f.get("component") or {}, f.get("vulnerability") or {}
        vid = str(v.get("vulnId", ""))
        # DT's own KEV flag counts too (the start page has no KEV catalog cache)
        listed = kev_id(kev, v)
        dt_kev = bool(v.get("isKev")) and not listed
        verdict, _, _ = rank_finding(
            p, f, inv.rules, {vid.upper()} if dt_kev else kev, vectors, machines
        )
        rows.append(
            FindingRow(
                team=team,
                project=p.name,
                project_version=p.version,
                project_uuid=p.uuid,
                component=str(c.get("name", "")),
                version=str(c.get("version", "")),
                component_uuid=str(c.get("uuid", "")),
                vuln_id=vid,
                vuln_uuid=str(v.get("uuid", "")),
                severity=str(v.get("severity") or "UNASSIGNED").upper(),
                source=str(v.get("source", "")),
                description=" ".join(str(v.get("description") or "").split()),
                purl=str(c.get("purl", "")),
                kev=(bool(listed) or dt_kev) and not verdict.data_error,
                kev_source=kev_source(kev, listed) if listed else "",
                tier=verdict.tier,
                reasons=verdict.reasons,
            )
        )
    if vectors is not None:
        vectors.save()
    return sort_rows(rows)


def _sev_rank(sev: str) -> int:
    return SEVERITIES.index(sev) if sev in SEVERITIES else len(SEVERITIES)


def sort_rows(rows: Iterable[FindingRow]) -> list[FindingRow]:
    return sorted(
        rows, key=lambda r: (r.tier or 9, not r.kev, _sev_rank(r.severity), r.team, r.vuln_id, r.where)
    )


def filter_rows(
    rows: list[FindingRow], team: str = "", min_sev: str = "", text: str = "", max_tier: int = 0
) -> list[FindingRow]:
    limit = _sev_rank(min_sev) if min_sev else len(SEVERITIES)
    needle = text.lower()
    return [
        r
        for r in rows
        if (not team or r.team == team)
        and _sev_rank(r.severity) <= limit
        and (not max_tier or 0 < r.tier <= max_tier)
        and (not needle or needle in f"{r.vuln_id} {r.component} {r.version} {r.where} {r.purl}".lower())
    ]


@dataclass
class Decision:
    state: str  # NOT_AFFECTED, FALSE_POSITIVE, EXPLOITABLE
    reason: str
    justification: str | None = None
    response: str | None = None
    review_by: date | None = None
    invalid: str = ""  # input that could not be read, e.g. a bad date

    def problems(self, today: date) -> list[str]:
        out = [self.invalid] if self.invalid else []
        if not self.reason.strip():
            out.append("a reason is required")
        if self.state == "EXPLOITABLE":
            if self.response not in ACCEPT_RESPONSES:
                out.append("an accepted risk needs Will Not Fix or Can Not Fix")
            if self.review_by is None:
                out.append("an accepted risk needs a review date")
        if self.review_by is not None and self.review_by <= today:
            out.append("the review date must be in the future")
        return out

    def label(self) -> str:
        bits = [self.state]
        if self.justification:
            bits.append(self.justification)
        if self.response:
            bits.append(self.response)
        if self.review_by:
            bits.append(f"review by {self.review_by}")
        return ", ".join(bits)


def ignore_item(r: FindingRow, d: Decision, today: date, via: str = "tui", by: str = "") -> IgnoreItem:
    """The same comment shape `ignore` writes, so `prune` and `unignore` read it alike:
    "<reason>[; review by <date>][; decided by <who>]; reviewed <day> via vulnflow <via>"."""
    review = f"; review by {d.review_by}" if d.review_by else ""
    if by:
        review += f"; decided by {by}"
    return IgnoreItem(
        team=r.team,
        project=r.project,
        project_uuid=r.project_uuid,
        component=r.component,
        version=r.version,
        component_uuid=r.component_uuid,
        vuln_id=r.vuln_id,
        vuln_uuid=r.vuln_uuid,
        comment=f"{' '.join(d.reason.split())}{review}; reviewed {today} via vulnflow {via}",
        project_version=r.project_version,
    )
