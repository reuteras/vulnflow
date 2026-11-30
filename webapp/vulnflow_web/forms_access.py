"""The [access.*] form (#140 phase 2): people's roles through tsidp (#143).

One block per inventory team (viewer, triager, admin) plus the cross-team entries
(admin, soc, config-admin: members); one tailnet policy source per line (group:<name>,
autogroup:member, a user login). apply() changes only the entries whose content differs,
with tomlkit, so every other section, comment and order stays as it was; an entry with
no sources left is removed. vulnflow's own loader checks the result before it is saved.
"""

from __future__ import annotations

from typing import Any

import tomlkit
from tomlkit.items import Table

from vulnflow.config import ACCESS_GLOBAL, ACCESS_TEAM_ROLES


def entries(text: str, teams: list[str]) -> list[dict[str, Any]]:
    """Every entry the form shows, filled from the file: {name, kind, roles: {role: [...]}}."""
    doc = tomlkit.parse(text)
    current = doc.get("access") or {}
    out = []
    for name, kind, roles in [
        *((g, "cross-team", ("members",)) for g in ACCESS_GLOBAL),
        *((t, "team", ACCESS_TEAM_ROLES) for t in sorted(teams)),
    ]:
        have = current.get(name) or {}
        out.append(
            {
                "name": name,
                "kind": kind,
                "roles": {r: [str(x) for x in have.get(r) or []] for r in roles},
            }
        )
    return out


def sources(raw: str) -> list[str]:
    """One source per line; blanks dropped, duplicates dropped (first kept)."""
    seen: list[str] = []
    for line in raw.splitlines():
        s = line.strip()
        if s and s not in seen:
            seen.append(s)
    return seen


def apply(text: str, teams: list[str], form: dict[str, str]) -> str:
    """The file with [access.*] as the form says (fields access.<name>.<role>). A field
    missing from the form leaves that role as it is: only what was submitted changes, so a
    partial or cut-off post can't remove roles."""
    doc = tomlkit.parse(text)
    for e in entries(text, teams):
        name = e["name"]
        want = {
            r: sources(form[f"access.{name}.{r}"]) if f"access.{name}.{r}" in form else have_r
            for r, have_r in e["roles"].items()
        }
        want = {r: v for r, v in want.items() if v}
        have = {r: v for r, v in e["roles"].items() if v}
        if want == have:
            continue
        if "access" not in doc:
            doc.add(tomlkit.nl())
            doc.add("access", tomlkit.table(is_super_table=True))
        access = doc["access"]
        if not isinstance(access, Table):
            raise ValueError("access in machines.toml is not a table")
        if not want:
            if name in access:
                del access[name]
            continue
        table = tomlkit.table()
        for role, values in want.items():
            table.add(role, values)
        access[name] = table
    if "access" in doc and not doc["access"]:
        del doc["access"]
    return tomlkit.dumps(doc)
