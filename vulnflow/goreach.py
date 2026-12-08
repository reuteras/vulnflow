"""Go findings govulncheck says the binary can't reach (#211), in every dt2dojo round.

Most Go standard-library and module findings are in code the binary never calls. The agent
(scripts/vulnflow-agent.py, on a host whose machines.toml entry sets `govulncheck`) runs
`govulncheck -mode=binary` on each Go binary against a local copy of the whole Go
vulnerability database and sends, per module component, one property per advisory:

    vulnflow:govulncheck:GO-2021-0113 = "symbol golang.org/x/text/language.Parse CVE-...,GHSA-..."
    vulnflow:govulncheck:scanned      = "v1.10.0 db 2026-11-24"

(DT stores them as group `vulnflow`, name `govulncheck:<id>`.) Only a module whose every
binary on the host was scanned gets them. This step reads them for the open findings on Go
components and, matching the finding's id or a DT alias against the advisory and its
aliases, writes through `triage.apply_ignores` (same ledger as `ignore`):

    module   no vulnerable package of the module is in the binary: NOT_AFFECTED
             (CODE_NOT_PRESENT)
    package  the package is linked, no vulnerable function is reachable: NOT_AFFECTED
             (CODE_NOT_REACHABLE)
    symbol   reachable: stays open

A finding this step closed is opened again (`triage.apply_reverts`, only if nobody changed
it since) when a later scan says `symbol`: a rebuilt binary that now calls the function.
KEV findings are closed too: "not in the binary" is a fact, not a judgement. A stripped
binary makes govulncheck report everything as `symbol`, so it closes nothing. Off unless
VULNFLOW_GO_REACH=1; docs/reachability.md has the design and what was checked.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from .clients import DependencyTrack, project_label
from .config import Inventory
from .duplicates import vulnerability_ids
from .triage import IgnoreItem, RevertItem, apply_ignores, apply_reverts, outstanding

PREFIX = "vulnflow:govulncheck:"
SCANNED = "scanned"
LEVELS = ("module", "package", "symbol")
JUSTIFICATIONS = {"module": "CODE_NOT_PRESENT", "package": "CODE_NOT_REACHABLE"}
COMMENT_START = "govulncheck "  # the comments this step writes (and may revert)


@dataclass
class Verdict:
    advisory: str  # GO-id
    level: str  # LEVELS
    where: str  # function, package or module
    aliases: set[str] = field(default_factory=set)


@dataclass
class Evidence:
    scanned: str = ""  # "v1.10.0 db 2026-11-24"
    verdicts: list[Verdict] = field(default_factory=list)

    def match(self, ids: set[str]) -> Verdict | None:
        """The highest level of the advisories that are the finding (by id or alias)."""
        hits = [v for v in self.verdicts if v.advisory in ids or v.aliases & ids]
        return max(hits, key=lambda v: LEVELS.index(v.level)) if hits else None


@dataclass
class ReachReport:
    written: list[str] = field(default_factory=list)
    reopened: list[str] = field(default_factory=list)
    already: int = 0
    kept: int = 0  # somebody else triaged them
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
            ev.scanned = value
            continue
        parts = value.split()
        if not parts or parts[0] not in LEVELS:
            continue
        aliases = {x for x in (parts[2].split(",") if len(parts) > 2 else []) if x}
        ev.verdicts.append(Verdict(key, parts[0], parts[1] if len(parts) > 1 else "", aliases))
    return ev


def _comment(ev: Evidence, v: Verdict, today: date) -> str:
    what = (
        f"no vulnerable package of {v.where} is in the binary"
        if v.level == "module"
        else f"package {v.where} is in the binary, no vulnerable function is reachable"
    )
    return (
        f"{COMMENT_START}{ev.scanned or '?'}: {v.advisory} {what}; automatic, dt2dojo; "
        f"reviewed {today} via vulnflow"
    )


def _ours(ledger: Path | None) -> set[tuple[str, str, str]]:
    """Ledger entries this step wrote (by project, component, vulnerability)."""
    out: set[tuple[str, str, str]] = set()
    if ledger is None or not ledger.is_file():
        return out
    for line in ledger.read_text(encoding="utf-8").splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("op") == "ignore" and str(e.get("comment", "")).startswith(COMMENT_START):
            out.add((str(e["project_uuid"]), str(e["component_uuid"]), str(e["vuln_uuid"])))
    return out


def reach(
    inv: Inventory,
    dt: DependencyTrack,
    *,
    apply: bool = False,
    ledger: Path | None = None,
    today: date | None = None,
) -> ReachReport:
    rep = ReachReport()
    today = today or date.today()
    props: dict[str, Evidence] = {}  # component uuid -> its govulncheck properties
    items: dict[str, list[IgnoreItem]] = {lvl: [] for lvl in JUSTIFICATIONS}

    def evidence_of(uuid: str, label: str) -> Evidence:
        if uuid not in props:
            try:
                got = dt.component_properties_or_none(uuid)
                if got is None:
                    rep.gone += 1  # no evidence: nothing closed this round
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
                items[hit.level].append(
                    IgnoreItem(
                        team=team_key,
                        project=p.name,
                        project_uuid=p.uuid,
                        component=str(c.get("name") or ""),
                        version=str(c.get("version") or ""),
                        component_uuid=uuid,
                        vuln_id=str(v.get("vulnId") or ""),
                        vuln_uuid=str(v.get("uuid") or ""),
                        comment=_comment(ev, hit, today),
                        project_version=p.version,
                    )
                )

    def line(it: IgnoreItem | RevertItem, what: str) -> str:
        return f"{it.label}: {it.component} {it.vuln_id} <- {what}"

    for level, todo in items.items():
        what = f"NOT_AFFECTED ({JUSTIFICATIONS[level]})"
        if not apply:
            rep.written += sorted(line(it, what) for it in todo)
            continue
        if not todo:
            continue
        written, skipped, kept, errors = apply_ignores(
            dt.http, todo, "NOT_AFFECTED", JUSTIFICATIONS[level], ledger=ledger
        )
        rep.written += sorted(line(it, what) for it in written)
        rep.already += len(skipped)
        rep.kept += len(kept)
        rep.errors += errors

    # what this step closed and a newer scan says is reachable after all
    ours = _ours(ledger)
    reopen: list[RevertItem] = []
    try:
        logged = outstanding(ledger) if ours and ledger is not None else []
    except ValueError as e:  # ReviewFileError: a damaged ledger
        rep.errors.append(str(e))
        logged = []
    for it in logged:
        if (it.project_uuid, it.component_uuid, it.vuln_uuid) not in ours:
            continue
        ev = evidence_of(it.component_uuid, f"{it.component} {it.version}")
        hit = ev.match({it.vuln_id})
        if hit is not None and hit.level == "symbol":
            reopen.append(it)
    if reopen and not apply:
        rep.reopened = sorted(line(it, "reachable now: open again") for it in reopen)
    elif reopen:
        done, _, errors = apply_reverts(dt.http, reopen, ledger)
        rep.reopened = sorted(line(it, "reachable now: open again") for it in done)
        rep.errors += errors
    return rep
