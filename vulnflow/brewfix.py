"""Review candidates from Homebrew backport claims in uploaded SBOMs.

Homebrew ships security fixes as patches with a new bottle revision (`libssh2 1.11.1_7`),
and its formula names what they fix (`resolves "CVE-2026-66032"` in a `patch do` block).
NVD knows only upstream versions, so the agent reports Homebrew packages without the `_N`
(scripts/vulnflow-agent.py, `clean_brew_version`) and every backported CVE shows up as an
open finding on every Homebrew host. The agent also reads the installed formula's `resolves`
lines from the Cellar (`<cellar>/<name>/<version_revision>/.brew/<name>.rb`, the formula it
was installed with) and sends them as the component property `vulnflow:homebrew:resolves`
(and the revision as `vulnflow:homebrew:revision`).

Read these properties for open findings on generic packages and match by vulnerability
ID or alias. SBOM properties are uploader-controlled, so matches are advisory and require
independent verification before triage. Nothing is fetched from Homebrew.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .clients import DependencyTrack, project_label
from .config import Inventory
from .duplicates import vulnerability_ids
from .patches import cve_id
from .textsafe import plain

RESOLVES = "vulnflow:homebrew:resolves"
REVISION = "vulnflow:homebrew:revision"


@dataclass
class BrewReport:
    written: list[str] = field(default_factory=list)
    already: int = 0
    kept: int = 0  # somebody else triaged them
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


def backports(inv: Inventory, dt: DependencyTrack) -> BrewReport:
    rep = BrewReport()
    props: dict[str, tuple[set[str], str]] = {}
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
                installed = f"{c.get('version')}" + (f"_{rev}" if rev else "")
                rep.candidates.append(
                    f"{team_key}/{project_label(plain(p.name), plain(p.version))}: "
                    f"{plain(c.get('name'))} {plain(installed)} "
                    f"{plain(v.get('vulnId'))} (SBOM claims backport for {plain(', '.join(hit))})"
                )
    rep.candidates.sort()
    return rep
