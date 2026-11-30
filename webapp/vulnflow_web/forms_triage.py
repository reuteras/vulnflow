"""The [triage.*] form (#140 phase 2b): reviewed decisions that every dt2dojo round applies
unattended (vulnflow/rules.py), so vulnflow's loader is strict on purpose: reason and
review_by required, review_by at most a year ahead, justification only with
NOT_AFFECTED, response only (and always) with EXPLOITABLE, KEV only with allow_kev.

One form per rule, so a submit only touches that rule (tomlkit keeps every other
section, rule and comment). A rule's name is fixed once it exists (it is in the analysis
comments and the ledger: rename by adding a new rule and deleting the old one).
"""

from __future__ import annotations

import datetime as dt
from typing import Any

import tomlkit
from tomlkit.items import Table

from vulnflow.config import (
    TRIAGE_JUSTIFICATIONS,
    TRIAGE_MAX_DAYS,
    TRIAGE_RESPONSES,
    TRIAGE_STATES,
)

LISTS = ("vulnerabilities", "versions", "projects")


def choices() -> dict[str, Any]:
    today = dt.date.today()
    return {
        "states": TRIAGE_STATES,
        "justifications": TRIAGE_JUSTIFICATIONS,
        "responses": TRIAGE_RESPONSES,
        "today": today.isoformat(),
        "max_review": (today + dt.timedelta(days=TRIAGE_MAX_DAYS)).isoformat(),
    }


def rules(text: str) -> list[dict[str, Any]]:
    """The rules in the file, as form values."""
    out = []
    for name, r in (tomlkit.parse(text).get("triage") or {}).items():
        review = r.get("review_by")
        out.append(
            {
                "name": str(name),
                **{k: [str(x) for x in r.get(k) or []] for k in LISTS},
                "component": str(r.get("component", "")),
                "teams": [str(x) for x in r.get("teams") or []],
                "state": str(r.get("state") or "NOT_AFFECTED"),
                "justification": str(r.get("justification") or ""),
                "response": str(r.get("response") or ""),
                "allow_kev": bool(r.get("allow_kev", False)),
                "reason": str(r.get("reason", "")),
                "review_by": review.isoformat() if isinstance(review, dt.date) else str(review or ""),
            }
        )
    return out


def _lines(raw: str) -> list[str]:
    seen: list[str] = []
    for line in raw.splitlines():
        s = line.strip()
        if s and s not in seen:
            seen.append(s)
    return seen


def apply(text: str, form: dict[str, Any], teams: list[str]) -> tuple[str, str]:
    """(new text, what) for one rule's form: action save (new or existing) or delete. Values
    the loader would refuse are written as given, so its message is what the user sees."""
    name = str(form.get("name", "")).strip()
    doc = tomlkit.parse(text)
    if form.get("action") == "delete":
        triage = doc.get("triage")
        if isinstance(triage, Table) and name in triage:
            del triage[name]
            if not triage:
                del doc["triage"]
        return tomlkit.dumps(doc), f"[triage.{name}] deleted"
    table = tomlkit.table()
    for key in ("vulnerabilities",):
        table.add(key, _lines(str(form.get(key, ""))))
    table.add("component", str(form.get("component", "")).strip())
    for key in ("versions", "projects"):
        if v := _lines(str(form.get(key, ""))):
            table.add(key, v)
    chosen = [t for t in teams if t in form.get("teams", [])]
    if chosen:
        table.add("teams", chosen)
    state = str(form.get("state") or "NOT_AFFECTED")
    if state != "NOT_AFFECTED":
        table.add("state", state)
    if j := str(form.get("justification") or ""):
        table.add("justification", j)
    if r := str(form.get("response") or ""):
        table.add("response", r)
    if form.get("allow_kev"):
        table.add("allow_kev", True)
    table.add("reason", " ".join(str(form.get("reason", "")).split()))
    review = str(form.get("review_by", "")).strip()
    try:
        table.add("review_by", dt.date.fromisoformat(review))
    except ValueError:
        table.add("review_by", review)  # not a date: the loader says so
    if "triage" not in doc:
        doc.add(tomlkit.nl())
        doc.add("triage", tomlkit.table(is_super_table=True))
    triage = doc["triage"]
    if not isinstance(triage, Table):
        raise ValueError("triage in machines.toml is not a table")
    existed = name in triage
    triage[name] = table
    return tomlkit.dumps(doc), f"[triage.{name}] {'changed' if existed else 'added'}"
