"""Debian tracker verdicts in every dt2dojo round (#182).

Dependency-Track keys an analysis on project + component + vulnerability, and `prune` only
carries a decision to a component with the identical package URL, so every Debian package
update (`curl 8.x-y+deb13u2` -> `+deb13u3`) is a new component and all its findings open
again. This runs after `prune` and before the `[triage.*]` rules, on open findings of Debian
components (vulnflow/debian.py matches them to the tracker), and writes through
`triage.apply_ignores` (same ledger as `ignore`):

- **fixed**: the installed source version is Debian's fixed version or newer (NVD's upstream
  range ignores backports): NOT_AFFECTED with CODE_NOT_PRESENT (as the runbook in
  docs/operations.md does it by hand), the same comment `ignore --from` writes for
  `debian --json` rows, plus "automatic".
- **carried acceptance**: Debian has no fix (`no-fix`), and a person accepted this
  vulnerability on this project's component of the same name before (an EXPLOITABLE
  "Debian tracker: ..." decision in the ledger, not reverted). It is carried to the new
  version only while the tracker still lists the same source package and release, the
  urgency is the same or lower, and the review date hasn't passed; the review date and the
  response (CAN_NOT_FIX unless the ledger recorded another) stay, so `prune` reopens it on
  the same day as the original. A no-fix vulnerability nobody accepted stays open.

Everything else (an update is available, can't compare, somebody already triaged it) is left
alone. The tracker file is downloaded at most once a day (debian.DebianTracker); loading it
takes a couple of seconds and a few hundred MB, released after the round.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from .clients import DependencyTrack
from .config import Inventory
from .debian import _URGENCY_ORDER, DebianFinding, DebianTracker, debian_findings
from .triage import ACCEPT_RESPONSES, IgnoreItem, apply_ignores, review_date

AUTO = "automatic, dt2dojo"
DEFAULT_RESPONSE = "CAN_NOT_FIX"  # what `debian --action no-fix` acceptances used
FIXED_JUSTIFICATION = "CODE_NOT_PRESENT"  # docs/operations.md: fixed by a Debian backport
ACCEPTED = re.compile(
    r"^Debian tracker: (?P<urgency>[a-z][a-z ]*?)(?: \((?P<status>[a-z]+)\))? in "
    r"(?P<release>[a-z]+), source package (?P<package>[^;\s]+);"
)
_RANK = {u: i for i, u in enumerate(_URGENCY_ORDER)}  # higher = less urgent


@dataclass
class DebAutoReport:
    written: list[str] = field(default_factory=list)
    already: int = 0
    kept: int = 0  # somebody else triaged them
    errors: list[str] = field(default_factory=list)


def acceptances(lines: Iterable[str]) -> dict[tuple[str, str, str], dict[str, Any]]:
    """Accepted Debian risks still in force in the ledger, newest per (project name,
    component name lowercased, vulnerability id)."""
    live: dict[tuple[str, str, str], dict[str, Any]] = {}
    for line in lines:
        try:
            e = json.loads(line)
            key = (str(e["project_uuid"]), str(e["component_uuid"]), str(e["vuln_uuid"]))
        except (json.JSONDecodeError, KeyError, TypeError):
            continue
        if e.get("op") in ("revert", "forget"):
            live.pop(key, None)
        elif e.get("op") == "ignore":
            live[key] = e
    out: dict[tuple[str, str, str], dict[str, Any]] = {}
    for e in live.values():
        if e.get("state") != "EXPLOITABLE" or not ACCEPTED.match(str(e.get("comment") or "")):
            continue
        k = (str(e.get("project")), str(e.get("component") or "").lower(), str(e.get("vuln_id")))
        if k not in out or str(e.get("at") or "") > str(out[k].get("at") or ""):
            out[k] = e
    return out


def _item(r: DebianFinding, comment: str) -> IgnoreItem:
    return IgnoreItem(
        team=r.team,
        project=r.project,
        project_uuid=r.project_uuid,
        component=r.component,
        version=r.version,
        component_uuid=r.component_uuid,
        vuln_id=r.vuln_id,
        vuln_uuid=r.vuln_uuid,
        comment=comment,
        project_version=r.project_version,
    )


def fixed_comment(r: DebianFinding, today: date) -> str:
    if r.fixed == "0":
        what = "not affected (Debian fixed_version 0)"
    else:
        what = f"fixed in {r.fixed}, installed {r.installed} is not older"
    return (
        f"Debian tracker: {what} in {r.release}, source package {r.package}; {AUTO}; "
        f"reviewed {today} via vulnflow"
    )


def carried(r: DebianFinding, accepted: dict[str, Any], today: date) -> tuple[str, str] | None:
    """(comment, response) to carry an earlier acceptance to this finding, or None."""
    m = ACCEPTED.match(str(accepted.get("comment") or ""))
    review = review_date(str(accepted.get("comment") or ""))
    if m is None or review is None or review < today:
        return None
    if (m["package"], m["release"]) != (r.package, r.release):
        return None
    if r.urgency not in _RANK or m["urgency"] not in _RANK or _RANK[r.urgency] < _RANK[m["urgency"]]:
        return None  # unknown, or more urgent than when it was accepted
    response = str(accepted.get("response") or DEFAULT_RESPONSE)
    if response not in ACCEPT_RESPONSES:
        return None
    status = f" ({r.status})" if r.status else ""
    comment = (
        f"Debian tracker: {r.urgency}{status} in {r.release}, source package {r.package}; "
        f"accepted on {accepted.get('version') or '?'} ({AUTO}); review by {review}; "
        f"reviewed {today} via vulnflow"
    )
    return comment, response


def auto_triage(
    inv: Inventory,
    dt: DependencyTrack,
    tracker: DebianTracker,
    *,
    apply: bool = False,
    ledger: Path | None = None,
    today: date | None = None,
) -> DebAutoReport:
    rep = DebAutoReport()
    today = today or date.today()
    rows, _, errors = debian_findings(inv, dt, tracker)
    rep.errors += errors
    lines: list[str] = []
    if ledger is not None and ledger.is_file():
        lines = ledger.read_text(encoding="utf-8", errors="replace").splitlines()
    accepted = acceptances(lines)
    fixed: list[IgnoreItem] = []
    carry: dict[str, list[IgnoreItem]] = {}  # by response
    for r in rows:
        if r.action == "fixed":
            fixed.append(_item(r, fixed_comment(r, today)))
        elif r.action == "no-fix":
            prev = accepted.get((r.project, r.component.lower(), r.vuln_id))
            got = carried(r, prev, today) if prev is not None else None
            if got is not None:
                carry.setdefault(got[1], []).append(_item(r, got[0]))
    batches: list[tuple[str, str | None, str | None, list[IgnoreItem], str]] = [
        ("NOT_AFFECTED", FIXED_JUSTIFICATION, None, fixed, "fixed")
    ]
    batches += [
        ("EXPLOITABLE", None, resp, items, "accepted before") for resp, items in sorted(carry.items())
    ]
    for state, justification, response, items, why in batches:
        if not items:
            continue
        if not apply:
            rep.written += [
                f"{it.label}: {it.component} {it.vuln_id} <- {state} ({why})" for it in items
            ]
            continue
        written, skipped, kept, errs = apply_ignores(
            dt.http, items, state, justification, ledger=ledger, response=response
        )
        rep.written += [f"{it.label}: {it.component} {it.vuln_id} <- {state} ({why})" for it in written]
        rep.already += len(skipped)
        rep.kept += len(kept)
        rep.errors += errs
    rep.written.sort()
    return rep
