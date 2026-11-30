"""The [chat.*] and [subscriptions.*] forms (#140 phase 2d).

[chat.<channel>]: a chat channel only for noisy products (match = "vendor" or
"vendor:product", min_tier 1..4). [subscriptions.<team>]: extra OpenCVE subscriptions per
team, kept out of git because they show the software stack; the form edits products as
"vendor:product" lines and writes them back as the products table. Each form changes only
its own channel or team, in place; vulnflow's loader checks the result. The preview also
shows chat_channel_warnings (a match that can never fire, e.g. when the team subscribes
to the whole vendor).
"""

from __future__ import annotations

from typing import Any

import tomlkit
from tomlkit.items import Table


def _lines(raw: str) -> list[str]:
    seen: list[str] = []
    for line in str(raw).splitlines():
        s = line.strip().lower()
        if s and s not in seen:
            seen.append(s)
    return seen


def _super(doc: Any, name: str) -> Table:
    if name not in doc:
        doc.add(tomlkit.nl())
        doc.add(name, tomlkit.table(is_super_table=True))
    t = doc[name]
    if not isinstance(t, Table):
        raise ValueError(f"{name} in machines.toml is not a table")
    return t


def channels(text: str) -> list[dict[str, Any]]:
    return [
        {
            "name": str(n),
            "match": [str(m) for m in c.get("match") or []],
            "min_tier": str(c.get("min_tier", "")),
        }
        for n, c in (tomlkit.parse(text).get("chat") or {}).items()
    ]


def subscriptions(text: str, teams: list[str]) -> list[dict[str, Any]]:
    current = tomlkit.parse(text).get("subscriptions") or {}
    out = []
    for team in teams:
        s = current.get(team) or {}
        products = [f"{v}:{p}" for v, ps in (s.get("products") or {}).items() for p in ps]
        out.append(
            {"team": team, "vendors": [str(v) for v in s.get("vendors") or []], "products": products}
        )
    return out


def apply_channel(text: str, form: dict[str, Any]) -> tuple[str, str]:
    name = str(form.get("name", "")).strip()
    doc = tomlkit.parse(text)
    sec = _super(doc, "chat")
    if form.get("action") == "delete":
        if name in sec:
            del sec[name]
        if not sec:
            del doc["chat"]
        return tomlkit.dumps(doc), f"[chat.{name}] deleted"
    existed = name in sec
    if not existed:
        sec[name] = tomlkit.table()
    t = sec[name]
    t["match"] = _lines(form.get("match", ""))
    tier = str(form.get("min_tier", "")).strip()
    if tier:
        t["min_tier"] = int(tier) if tier.isdigit() else tier  # not a number: the loader says so
    elif "min_tier" in t:
        del t["min_tier"]
    return tomlkit.dumps(doc), f"[chat.{name}] {'changed' if existed else 'added'}"


def apply_subscriptions(text: str, form: dict[str, Any]) -> tuple[str, str]:
    team = str(form.get("team", "")).strip()
    doc = tomlkit.parse(text)
    sec = _super(doc, "subscriptions")
    vendors = _lines(form.get("vendors", ""))
    products: dict[str, list[str]] = {}
    for line in _lines(form.get("products", "")):
        vendor, _, product = line.partition(":")
        products.setdefault(vendor, [])
        if product and product not in products[vendor]:
            products[vendor].append(product)
    if not vendors and not products:
        if team in sec:
            del sec[team]
        if not sec:
            del doc["subscriptions"]
        return tomlkit.dumps(doc), f"[subscriptions.{team}] removed"
    existed = team in sec
    t = sec[team] if existed else tomlkit.table()
    if vendors:
        t["vendors"] = vendors
    elif "vendors" in t:
        del t["vendors"]
    if "products" in t:
        del t["products"]
    if products:
        pt = tomlkit.table()
        for vendor, ps in products.items():
            pt[vendor] = ps
        t["products"] = pt
    if not existed:
        sec[team] = t
    return tomlkit.dumps(doc), f"[subscriptions.{team}] {'changed' if existed else 'added'}"
