"""Findings Homebrew already patched (#190), in every dt2dojo round.

Homebrew ships security fixes as patches with a new bottle revision (`libssh2 1.11.1_7`),
and its formula names what they fix (`resolves "CVE-2026-66032"` in a `patch do` block).
NVD knows only upstream versions, so the agent reports Homebrew packages without the `_N`
(scripts/vulnflow-agent.py, `clean_brew_version`) and every backported CVE shows up as an
open finding on every Homebrew host. The agent also reads the installed formula's `resolves`
lines from the Cellar (`<cellar>/<name>/<version_revision>/.brew/<name>.rb`, the formula it
was installed with) and sends them as the component property `vulnflow:homebrew:resolves`
(and the revision as `vulnflow:homebrew:revision`).

This step reads that property for the components with open findings (pkg:generic only:
that's what the agent's Homebrew components are) and marks a finding NOT_AFFECTED
(CODE_NOT_PRESENT) when its id or one of its aliases is in the list, through
`triage.apply_ignores` (same ledger as `ignore`). Nothing is fetched from Homebrew: hosts
whose agent predates this send no property, and nothing changes for them.

Only on an agent's own project (`trusted`, machines.agent_project): elsewhere the property
is whatever the uploader wrote, a claim and not evidence (security audit 2026-12-08,
finding 1); those findings are counted, not touched. A decision made here is about that
installed formula, so it is never carried to another version or copied to an alias
(triage.sbom_claim, which recognises the comment written below: keep them in step).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from .clients import DependencyTrack, project_label
from .config import Inventory
from .duplicates import vulnerability_ids
from .patches import cve_id
from .triage import IgnoreItem, apply_ignores

RESOLVES = "vulnflow:homebrew:resolves"
REVISION = "vulnflow:homebrew:revision"
JUSTIFICATION = "CODE_NOT_PRESENT"  # as for a Debian backport (docs/operations.md)


@dataclass
class BrewReport:
    written: list[str] = field(default_factory=list)
    already: int = 0
    kept: int = 0  # somebody else triaged them
    untrusted: int = 0  # matching findings outside agent projects: not touched
    gone: int = 0  # components replaced by an upload during the round: next round
    errors: list[str] = field(default_factory=list)


def prop(props: list[dict[str, Any]], name: str) -> str:
    """A CycloneDX property as DT stores it: `vulnflow:homebrew:resolves` arrives as group
    `vulnflow`, name `homebrew:resolves` (DT splits at the first colon, as with syft's)."""
    for p in props:
        group, pname = str(p.get("groupName") or ""), str(p.get("propertyName") or "")
        if pname == name or (group and f"{group}:{pname}" == name):
            return str(p.get("propertyValue") or "")
    return ""


def backports(
    inv: Inventory,
    dt: DependencyTrack,
    *,
    apply: bool = False,
    ledger: Path | None = None,
    today: date | None = None,
    trusted: Callable[[str, str], bool] | None = None,
) -> BrewReport:
    """trusted: machines.agent_project; None trusts no project (closes nothing)."""
    rep = BrewReport()
    is_agents = trusted or (lambda name, version: False)
    today = today or date.today()
    props: dict[str, tuple[set[str], str]] = {}  # component uuid -> (resolves, revision)
    items: list[IgnoreItem] = []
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
                if not uuid or not str(c.get("purl") or "").startswith("pkg:generic/"):
                    continue
                if uuid not in props:
                    try:
                        found = dt.component_properties_or_none(uuid)
                        if found is None:
                            rep.gone += 1
                        got = found or []
                    except Exception as e:
                        rep.errors.append(f"properties of {c.get('name')} {c.get('version')}: {e}")
                        got = []
                    ids = {x.strip() for x in prop(got, RESOLVES).split(",") if x.strip()}
                    props[uuid] = (ids, prop(got, REVISION))
                resolves, rev = props[uuid]
                if not resolves:
                    continue
                vids = vulnerability_ids(v)
                hit = sorted((vids | {cve_id(i) for i in vids}) & resolves)
                if not hit:
                    continue
                if not is_agents(p.name, p.version or ""):
                    rep.untrusted += 1
                    continue
                installed = f"{c.get('version')}" + (f"_{rev}" if rev else "")
                items.append(
                    IgnoreItem(
                        team=team_key,
                        project=p.name,
                        project_uuid=p.uuid,
                        component=str(c.get("name") or ""),
                        version=str(c.get("version") or ""),
                        component_uuid=uuid,
                        vuln_id=str(v.get("vulnId") or ""),
                        vuln_uuid=str(v.get("uuid") or ""),
                        comment=(
                            f"Homebrew {c.get('name')} {installed} backports the fix (its formula "
                            f"resolves {', '.join(hit)}); automatic, dt2dojo; reviewed {today} via "
                            "vulnflow"
                        ),
                        project_version=p.version,
                    )
                )
    if not items:
        return rep
    if not apply:
        rep.written = sorted(f"{it.label}: {it.component} {it.vuln_id} <- NOT_AFFECTED" for it in items)
        return rep
    written, skipped, kept, errors = apply_ignores(
        dt.http, items, "NOT_AFFECTED", JUSTIFICATION, ledger=ledger
    )
    rep.written = sorted(f"{it.label}: {it.component} {it.vuln_id} <- NOT_AFFECTED" for it in written)
    rep.already, rep.kept = len(skipped), len(kept)
    rep.errors += errors
    return rep
