"""Review candidates from Go reachability claims in uploaded SBOMs.

Most Go standard-library and module findings are in code the binary never calls. The agent
(scripts/vulnflow-agent.py, on a host whose machines.toml entry sets `govulncheck`) runs
`govulncheck -mode=binary` on each Go binary against a local copy of the whole Go
vulnerability database and sends, per module component, one property per advisory:

    vulnflow:govulncheck:GO-2021-0113 = "symbol golang.org/x/text/language.Parse CVE-...,GHSA-..."
    vulnflow:govulncheck:scanned      = "v1.10.0 db 2026-11-24"

(DT stores them as group `vulnflow`, name `govulncheck:<id>`.) This report reads them for
open Go findings and matches advisory IDs and aliases. The strongest level wins:
`module` and `package` are review candidates, while `symbol` indicates reachability.
SBOM properties are uploader-controlled, so use independent evidence before triage.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .clients import DependencyTrack, project_label
from .config import Inventory
from .duplicates import vulnerability_ids
from .textsafe import plain

PREFIX = "vulnflow:govulncheck:"
SCANNED = "scanned"
LEVELS = ("module", "package", "symbol")
JUSTIFICATIONS = {"module": "CODE_NOT_PRESENT", "package": "CODE_NOT_REACHABLE"}


@dataclass
class Verdict:
    advisory: str  # GO-id
    level: str  # LEVELS
    aliases: set[str] = field(default_factory=set)


@dataclass
class Evidence:
    verdicts: list[Verdict] = field(default_factory=list)

    def match(self, ids: set[str]) -> Verdict | None:
        """The highest level of the advisories that are the finding (by id or alias)."""
        hits = [v for v in self.verdicts if v.advisory in ids or v.aliases & ids]
        return max(hits, key=lambda v: LEVELS.index(v.level)) if hits else None


@dataclass
class ReachReport:
    candidates: list[str] = field(default_factory=list)
    gone: int = 0  # components replaced by an upload during the round: next round
    errors: list[str] = field(default_factory=list)


def evidence(props: list[dict[str, Any]]) -> Evidence:
    """govulncheck's properties of a component (DT's groupName/propertyName split)."""
    ev = Evidence()
    for p in props:
        group, name = str(p.get("groupName") or ""), str(p.get("propertyName") or "")
        full = f"{group}:{name}" if group else name
        if not full.startswith(PREFIX):
            continue
        key, value = full[len(PREFIX) :], str(p.get("propertyValue") or "")
        if key == SCANNED:
            continue
        parts = value.split()
        if not parts or parts[0] not in LEVELS:
            continue
        aliases = {x for x in (parts[2].split(",") if len(parts) > 2 else []) if x}
        ev.verdicts.append(Verdict(key, parts[0], aliases))
    return ev


def reach(inv: Inventory, dt: DependencyTrack) -> ReachReport:
    rep = ReachReport()
    props: dict[str, Evidence] = {}

    def evidence_of(uuid: str, label: str) -> Evidence:
        if uuid not in props:
            try:
                got = dt.component_properties_or_none(uuid)
                if got is None:
                    rep.gone += 1
                props[uuid] = evidence(got or [])
            except Exception as e:
                rep.errors.append(f"properties of {label}: {e}")
                props[uuid] = Evidence()
        return props[uuid]

    seen: set[str] = set()
    for team_key, t in sorted(inv.teams.items()):
        try:
            projects = [p for p in dt.projects_by_tag(t.dtrack_tag) if p.active]
        except Exception as e:
            rep.errors.append(f"list DT projects for '{t.dtrack_tag}': {e}")
            continue
        for p in projects:
            if p.uuid in seen:
                continue
            seen.add(p.uuid)
            try:
                findings = dt.findings(p.uuid)
            except Exception as e:
                rep.errors.append(f"findings of {project_label(p.name, p.version)}: {e}")
                continue
            for f in findings:
                c, v = f.get("component") or {}, f.get("vulnerability") or {}
                uuid = str(c.get("uuid") or "")
                if not uuid or not str(c.get("purl") or "").startswith("pkg:golang/"):
                    continue
                ev = evidence_of(uuid, f"{c.get('name')} {c.get('version')}")
                hit = ev.match(vulnerability_ids(v)) if ev.verdicts else None
                if hit is None or hit.level not in JUSTIFICATIONS:
                    continue
                rep.candidates.append(
                    f"{team_key}/{project_label(plain(p.name), plain(p.version))}: "
                    f"{plain(c.get('name'))} {plain(v.get('vulnId'))} "
                    f"(SBOM claims {JUSTIFICATIONS[hit.level]}, {plain(hit.advisory)})"
                )
    rep.candidates.sort()
    return rep
