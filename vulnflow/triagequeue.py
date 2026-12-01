"""Triage decisions from the start page (#198), applied by dt2dojo.

The start page (`webapp/vulnflow_web`, `/triage`) lets people triage findings from a phone:
it lists open findings with the read-only DT key and, for a person with a triager role,
takes a decision with a reason. It never writes to Dependency-Track itself (its key stays
read-only); it appends a *request* to a queue file, data/triage-requests.jsonl, and every
`dt2dojo` round applies the pending ones with the maintenance key through
`triage.apply_ignores`, like the triage rules: same ledger (`vulnflow unignore` takes it
back), a finding somebody already triaged is left alone, and the comment says who decided:
"<reason>; review by <date>; decided by <user>; reviewed <day> via vulnflow web".

The file is append-only JSON lines, written by both sides (each line one write with
O_APPEND, so lines don't interleave):

    {"op": "request", "id": ..., "at": ..., "user": ..., "groups": [...], "team": ...,
     "project_uuid": ..., "component_uuid": ..., "vuln_uuid": ..., "vuln_id": ...,
     "state": ..., "justification": ..., "response": ..., "reason": ..., "review_by": ...}
    {"op": "result", "id": ..., "at": ..., "outcome": "written|already|kept|refused|expired|error",
     "detail": ...}

dt2dojo does not trust the request: it checks it again (state, reason, review date at most
a year ahead, the person's groups give them a triager role for the team) and looks the
finding up in Dependency-Track as an open finding of that team's projects; names and
versions in the comment and ledger come from Dependency-Track, not from the request. A
request that waited longer than MAX_AGE_DAYS is dropped ("expired"): the finding may have
changed since somebody looked at it.

What this does not protect against: whoever can write the file (the start page's
container, the operator) can ask for any finding of any team to be suppressed, as if a
triager did. The roles are checked where the login is, in the start page.
"""

from __future__ import annotations

import json
import os
import secrets
import unicodedata
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from .config import ACCESS_TEAM_ROLES, Inventory, access_claim
from .patches import open_findings
from .textsafe import BIDI_CONTROLS
from .triage import ACCEPT_RESPONSES, STATES, UNSET, IgnoreItem, apply_ignores

QUEUE_FILE = "triage-requests.jsonl"
MAX_AGE_DAYS = 7
MAX_REVIEW_DAYS = 366  # like [triage.*]: a decision is looked at again within a year
MAX_REASON = 500
OUTCOMES = ("written", "already", "kept", "refused", "expired", "error")
ADMIN = "vulnflow-admin"  # [access.admin]: every team
DECIDE_ROLES = ("triager", "admin")  # [access.<team>]


def allowed_teams(groups: Iterable[str], teams: Iterable[str]) -> set[str]:
    """Teams whose findings a person with these groups claim values may triage."""
    g = set(groups)
    names = set(teams)
    if ADMIN in g:
        return names
    return {t for t in names if any(access_claim(t, role) in g for role in DECIDE_ROLES)}


def visible_teams(groups: Iterable[str], teams: Iterable[str]) -> set[str]:
    """Teams whose findings a person may see: any role for the team, or soc/admin."""
    g = set(groups)
    names = set(teams)
    if g & {ADMIN, access_claim("soc")}:
        return names
    return {t for t in names if any(access_claim(t, role) in g for role in ACCESS_TEAM_ROLES)}


@dataclass
class Request:
    id: str
    at: str
    user: str
    groups: list[str]
    team: str
    project: str
    project_version: str
    project_uuid: str
    component: str
    version: str
    component_uuid: str
    vuln_id: str
    vuln_uuid: str
    state: str
    reason: str
    justification: str = ""
    response: str = ""
    review_by: str = ""  # YYYY-MM-DD, or ""

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.project_uuid, self.component_uuid, self.vuln_uuid)

    @property
    def label(self) -> str:
        bits = [self.state]
        if self.justification:
            bits.append(self.justification)
        if self.response:
            bits.append(self.response)
        if self.review_by:
            bits.append(f"review by {self.review_by}")
        return ", ".join(bits)


@dataclass
class Status:
    request: Request
    outcome: str = ""  # "" while pending
    detail: str = ""
    done_at: str = ""


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def new_id() -> str:
    return secrets.token_hex(8)


def _write_line(path: Path, entry: dict[str, Any]) -> None:
    """One line, one write, O_APPEND: the start page and dt2dojo both append. The file is
    created group-writable by vulnflow.sh; created here (tests, by hand) it is 0660."""
    data = (json.dumps(entry, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o660)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def submit(path: Path, req: Request) -> None:
    _write_line(path, {"op": "request", **asdict(req)})


def record(path: Path, req_id: str, outcome: str, detail: str = "") -> None:
    if outcome not in OUTCOMES:
        raise ValueError(f"outcome must be one of {OUTCOMES}")
    _write_line(
        path, {"op": "result", "id": req_id, "at": now_iso(), "outcome": outcome, "detail": detail}
    )


_FIELDS = {f for f in Request.__dataclass_fields__}


def load(path: Path) -> list[Status]:
    """Every request with its result, oldest first. Lines that aren't ours are skipped."""
    if not path.is_file():
        return []
    out: dict[str, Status] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(e, dict):
            continue
        rid = str(e.get("id") or "")
        if e.get("op") == "request" and rid and rid not in out:
            fields = {k: v for k, v in e.items() if k in _FIELDS}
            try:
                req = Request(**fields)
            except TypeError:  # a field missing
                continue
            req.groups = [str(g) for g in req.groups] if isinstance(req.groups, list) else []
            out[rid] = Status(req)
        elif e.get("op") == "result" and rid in out and not out[rid].outcome:
            out[rid].outcome = str(e.get("outcome") or "")
            out[rid].detail = str(e.get("detail") or "")
            out[rid].done_at = str(e.get("at") or "")
    return list(out.values())


def pending(path: Path) -> list[Request]:
    return [s.request for s in load(path) if not s.outcome]


def problems(req: Request, teams: Iterable[str], today: date) -> list[str]:
    """Why a request can't be applied as it is ([] = fine). The start page checks the same
    before it queues one; dt2dojo checks again."""
    out = []
    if req.state not in STATES:
        out.append(f"state must be one of {STATES}")
    if not req.reason.strip():
        out.append("a reason is required")
    if len(req.reason) > MAX_REASON:
        out.append(f"the reason is longer than {MAX_REASON} characters")
    if req.justification and req.state != "NOT_AFFECTED":
        out.append("a justification goes with NOT_AFFECTED only")
    if req.state == "EXPLOITABLE" and req.response not in ACCEPT_RESPONSES:
        out.append("an accepted risk needs Will Not Fix or Can Not Fix")
    if req.response and req.state != "EXPLOITABLE":
        out.append("a response goes with an accepted risk (EXPLOITABLE) only")
    review: date | None = None
    if req.review_by:
        try:
            review = date.fromisoformat(req.review_by)
        except ValueError:
            out.append(f"review date {req.review_by!r} is not YYYY-MM-DD")
    if req.state == "EXPLOITABLE" and not req.review_by:
        out.append("an accepted risk needs a review date")
    if review is not None:
        if review <= today:
            out.append("the review date must be in the future")
        elif review > today + timedelta(days=MAX_REVIEW_DAYS):
            out.append("the review date is more than a year ahead")
    if req.team not in allowed_teams(req.groups, teams):
        out.append(f"{req.user or 'nobody'} has no triager role for team {req.team!r}")
    return out


def one_line(s: object) -> str:
    """Text from the form as one line for a DT comment: no control characters or bidi
    overrides (whoever prints the ledger or a report gets them), whitespace collapsed."""
    t = "".join(
        " " if c.isspace() else c
        for c in str(s or "")
        if c.isspace() or (unicodedata.category(c) != "Cc" and c not in BIDI_CONTROLS)
    )
    return " ".join(t.split())


def comment(req: Request, today: date) -> str:
    review = f"; review by {req.review_by}" if req.review_by else ""
    who = one_line(req.user)[:80] or "unknown"
    reason = one_line(req.reason)[:MAX_REASON]
    return f"{reason}{review}; decided by {who}; reviewed {today} via vulnflow web"


@dataclass
class QueueReport:
    written: list[str] = field(default_factory=list)
    already: list[str] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)
    expired: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def apply_requests(
    inv: Inventory,
    dt: Any,
    path: Path,
    *,
    apply: bool = True,
    ledger: Path | None = None,
    today: date | None = None,
    now: datetime | None = None,
) -> QueueReport:
    """Apply the pending requests in `path` with `dt`, the maintenance key's
    DependencyTrack. With apply=False nothing is written to DT or to the queue; the report
    says what would happen. A request that failed to write stays pending (until it
    expires), like one whose finding could not be looked up."""
    rep = QueueReport()
    reqs = pending(path)
    if not reqs:
        return rep
    day = today or date.today()
    moment = now or datetime.now(UTC)

    def done(req: Request, outcome: str, detail: str, bucket: list[str]) -> None:
        bucket.append(
            f"{req.team} {req.vuln_id} on {req.component} in {req.project} ({req.user}): {detail}"
        )
        if apply:
            record(path, req.id, outcome, detail)

    todo: list[Request] = []
    for req in reqs:
        try:
            at = datetime.fromisoformat(req.at)
        except ValueError:
            at = None
        if at is None or at.tzinfo is None or moment - at > timedelta(days=MAX_AGE_DAYS):
            done(req, "expired", f"not applied within {MAX_AGE_DAYS} days; decide again", rep.expired)
            continue
        why = problems(req, inv.teams, day)
        if why:
            done(req, "refused", "; ".join(why), rep.refused)
            continue
        todo.append(req)
    if not todo:
        return rep
    # the findings as Dependency-Track has them now, for the teams asked about
    found: dict[tuple[str, str, str], tuple[str, Any, dict[str, Any]]] = {}
    lookup_errors: list[str] = []
    for team in sorted({r.team for r in todo}):
        for t, p, f in open_findings(inv, dt, team, lookup_errors):
            c, v = f.get("component") or {}, f.get("vulnerability") or {}
            found[(p.uuid, str(c.get("uuid", "")), str(v.get("uuid", "")))] = (t, p, f)
    rep.errors += lookup_errors
    for req in todo:
        hit = found.get(req.key)
        if hit is None or hit[0] != req.team:
            if lookup_errors:  # maybe just not listed this time: try again next round
                continue
            done(
                req,
                "refused",
                f"not an open finding of team {req.team} (fixed or triaged since?)",
                rep.refused,
            )
            continue
        team, p, f = hit
        c, v = f.get("component") or {}, f.get("vulnerability") or {}
        state = str((f.get("analysis") or {}).get("state") or "")
        if state not in UNSET:  # somebody is on it (IN_TRIAGE, ...), as the rules do
            done(req, "kept", f"already triaged as {state}; left alone", rep.kept)
            continue
        item = IgnoreItem(
            team=team,
            project=p.name,
            project_uuid=p.uuid,
            component=str(c.get("name", "")),
            version=str(c.get("version", "")),
            component_uuid=req.component_uuid,
            vuln_id=str(v.get("vulnId", "")),
            vuln_uuid=req.vuln_uuid,
            comment=comment(req, day),
            project_version=p.version,
        )
        if not apply:
            rep.written.append(f"would write {req.label}: {item.label} {item.component} {item.vuln_id}")
            continue
        written, skipped, kept, errors = apply_ignores(
            dt.http,
            [item],
            req.state,
            req.justification or None,
            ledger=ledger,
            response=req.response or None,
        )
        if written:
            done(req, "written", req.label, rep.written)
        elif skipped:
            done(req, "already", f"already {req.state}", rep.already)
        elif kept:
            done(req, "kept", f"already triaged as {kept[0].state}; left alone", rep.kept)
        else:  # DT unreachable, ...: stays pending, tried again next round
            rep.errors += errors or [f"{item.label}: {item.vuln_id}: not written"]
    return rep
