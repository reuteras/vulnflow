"""The [groups.*] and [hosts.*] forms (#140 phase 2c).

A group holds shared agent settings and its `hosts` list; a host can override any of them
and carries the asset context (which a group can't: one group can run a public service
and an internal admin page). Blank means inherit: the key is removed, so the group's value
or the default applies. Each form changes only the keys it manages, in place, so `images`,
`packages`, other keys and comments in the same table stay as they are. vulnflow's loader
checks the result (unknown teams, scans, a host in two groups, review without eol or
certified, ...) before anything is saved.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

import tomlkit
from tomlkit.items import Table

from vulnflow.config import (
    CONTAINERS_AS,
    CRITICALITIES,
    EXPOSURES,
    INPUTS,
    MACHINE_KINDS,
    SCANS,
)

AGENT_KEYS = ("team", "kind", "containers_team", "containers_as")
FLAGS = ("eol", "certified", "vendor")


def choices(teams: list[str]) -> dict[str, Any]:
    return {
        "teams": teams,
        "kinds": MACHINE_KINDS,
        "scans": SCANS,
        "containers_as": CONTAINERS_AS,
        "exposures": EXPOSURES,
        "inputs": INPUTS,
        "criticalities": CRITICALITIES,
    }


def _lines(raw: str) -> list[str]:
    seen: list[str] = []
    for line in str(raw).splitlines():
        s = line.strip()
        if s and s not in seen:
            seen.append(s)
    return seen


def _set(table: Table, key: str, value: Any) -> None:
    """Set key, or remove it when the value is empty (blank = inherit or default)."""
    if value in (None, "", []):
        if key in table:
            del table[key]
    elif table.get(key) != value:
        table[key] = value


def _super(doc: Any, name: str) -> Table:
    if name not in doc:
        doc.add(tomlkit.nl())
        doc.add(name, tomlkit.table(is_super_table=True))
    t = doc[name]
    if not isinstance(t, Table):
        raise ValueError(f"{name} in machines.toml is not a table")
    return t


def groups(text: str) -> list[dict[str, Any]]:
    out = []
    for name, g in (tomlkit.parse(text).get("groups") or {}).items():
        out.append(
            {
                "name": str(name),
                **{k: str(g.get(k, "")) for k in AGENT_KEYS},
                "scans": [str(x) for x in g.get("scans") or []],
                "language_paths": [str(x) for x in g.get("language_paths") or []],
                "hosts": [str(x) for x in g.get("hosts") or []],
            }
        )
    return out


def hosts(text: str) -> list[dict[str, Any]]:
    doc = tomlkit.parse(text)
    member = {
        str(h): str(g) for g, gs in (doc.get("groups") or {}).items() for h in gs.get("hosts") or []
    }
    overrides = doc.get("hosts") or {}
    names = list(member) + [str(h) for h in overrides if str(h) not in member]
    out = []
    for h in names:
        o = overrides.get(h) or {}
        review = o.get("review")
        out.append(
            {
                "name": h,
                "group": member.get(h) or str(o.get("group", "")),
                **{k: str(o.get(k, "")) for k in AGENT_KEYS},
                "scans_set": "scans" in o,
                "scans": [str(x) for x in o.get("scans") or []],
                "language_paths": [str(x) for x in o.get("language_paths") or []],
                "version": str(o.get("version", "")),
                **{k: str(o.get(k, "")) for k in ("exposure", "input", "criticality")},
                **{k: bool(o.get(k, False)) for k in FLAGS},
                "review": review.isoformat() if isinstance(review, dt.date) else str(review or ""),
                "kept": sorted(set(o) & {"images", "packages"}),
            }
        )
    return out


def apply_group(text: str, form: dict[str, Any]) -> tuple[str, str]:
    name = str(form.get("name", "")).strip()
    doc = tomlkit.parse(text)
    sec = _super(doc, "groups")
    if form.get("action") == "delete":
        if name in sec:
            del sec[name]
        if not sec:
            del doc["groups"]
        return tomlkit.dumps(doc), f"[groups.{name}] deleted"
    existed = name in sec
    if not existed:
        sec[name] = tomlkit.table()
    t = sec[name]
    for k in AGENT_KEYS:
        _set(t, k, str(form.get(k, "")).strip())
    _set(t, "scans", [s for s in SCANS if s in form.get("scans", [])])
    _set(t, "language_paths", _lines(form.get("language_paths", "")))
    t["hosts"] = _lines(form.get("hosts", ""))
    return tomlkit.dumps(doc), f"[groups.{name}] {'changed' if existed else 'added'}"


def apply_host(text: str, form: dict[str, Any]) -> tuple[str, str]:
    name = str(form.get("name", "")).strip()
    doc = tomlkit.parse(text)
    if form.get("action") == "delete":
        for g in (doc.get("groups") or {}).values():
            members = g.get("hosts")
            if members is not None and name in [str(x) for x in members]:
                g["hosts"] = [str(x) for x in members if str(x) != name]
        sec = doc.get("hosts")
        if isinstance(sec, Table) and name in sec:
            del sec[name]
            if not sec:
                del doc["hosts"]
        return tomlkit.dumps(doc), f"host {name} deleted"
    sec = _super(doc, "hosts")
    existed = name in sec or any(
        name in [str(x) for x in g.get("hosts") or []] for g in (doc.get("groups") or {}).values()
    )
    join = str(form.get("join_group", "")).strip()  # a new host listed in a group
    if join and not existed:
        g = (doc.get("groups") or {}).get(join)
        if g is not None:
            g["hosts"] = [*[str(x) for x in g.get("hosts") or []], name]
    if name not in sec:
        sec[name] = tomlkit.table()
    t = sec[name]
    for k in AGENT_KEYS:
        _set(t, k, str(form.get(k, "")).strip())
    _set(t, "scans", [s for s in SCANS if s in form.get("scans", [])] if form.get("scans_set") else None)
    _set(t, "language_paths", _lines(form.get("language_paths", "")))
    _set(t, "version", str(form.get("version", "")).strip())
    for k in ("exposure", "input", "criticality"):
        _set(t, k, str(form.get(k, "")).strip())
    for k in FLAGS:
        _set(t, k, True if form.get(k) else None)
    review = str(form.get("review", "")).strip()
    try:
        _set(t, "review", dt.date.fromisoformat(review) if review else None)
    except ValueError:
        _set(t, "review", review)  # not a date: the loader says so
    if not t:  # nothing overridden: the group's settings apply
        del sec[name]
    if not sec:
        del doc["hosts"]
    return tomlkit.dumps(doc), f"host {name} {'changed' if existed else 'added'}"
