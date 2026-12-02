"""The fixes on the start page (#216): what to change, and what that closes.

Read from the file every dt2dojo round writes (vulnflow.fixfile, mounted read-only as
VULNFLOW_FIXES_FILE); the page needs no DT key, no Debian tracker and no `data/`. Each
person sees their teams only: a fix shared with another team shows the person's own
places and finding count, not the other team's hosts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

STALE_HOURS = 2.0  # rounds run every 30 minutes: older means dt2dojo isn't running
LONG_TAIL_MAX = 50  # lower-priority fixes listed; the rest are counted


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


@dataclass
class Unfixed:
    vuln_id: str
    component: str
    version: str
    tier: int
    kev: bool
    why: str
    projects: list[str]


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
    errors: list[str] = field(default_factory=list)

    @property
    def stale(self) -> bool:
        return self.age_hours is not None and self.age_hours > STALE_HOURS


def _int(v: Any) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


def _strs(v: Any) -> list[str]:
    return [str(x) for x in v] if isinstance(v, list) else []


def build(doc: dict[str, Any], teams: set[str], team: str = "", now: datetime | None = None) -> View:
    """The page for someone who may see `teams` (narrowed to `team` when set)."""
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
        )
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
                )
            )
    for name, per in (doc.get("waiting") or {}).items():
        n = sum(_int(c) for t, c in (per or {}).items() if t in show) if isinstance(per, dict) else 0
        if n:
            v.waiting.append((str(name), n))
    v.errors = _strs(doc.get("errors"))[:3]
    return v
