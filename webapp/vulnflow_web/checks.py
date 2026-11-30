"""Dry runs on the start page (#140 phase 3), with vulnflow's own functions and a
read-only Dependency-Track key (DT_WEB_API_KEY, team vulnflow-web: VIEW_PORTFOLIO and
VIEW_VULNERABILITY only, so nothing here can write):

- hosts that stopped pushing SBOMs (machines.last_pushes, as `vulnflow machines`);
- what the triage rules would do (rules.apply_rules with apply=False, as
  `vulnflow triage-rules`), for all rules or the one being previewed. KEV comes from DT's
  own flag on the finding only: the page has no KEV catalog cache;
- subscription suggestions (subscriptions.suggest, as `vulnflow suggest-subscriptions`
  without OpenCVE: the page has no OpenCVE token).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vulnflow.clients import DependencyTrack


@dataclass
class Result:
    title: str
    lines: list[str] = field(default_factory=list)
    text: str = ""
    error: str = ""
    seconds: float = 0.0


def client(env: dict[str, str]) -> DependencyTrack | None:
    url, key = env.get("DT_WEB_URL", ""), env.get("DT_WEB_API_KEY", "")
    return DependencyTrack(url, key) if url and key else None


def _load(machines: Path, inventory: Path) -> tuple[Any, Any]:
    from vulnflow.config import add_subscriptions, load_inventory, load_machines

    inv = load_inventory(inventory)
    m = load_machines(machines, inv.teams)
    add_subscriptions(inv, m)
    return inv, m


def _run(title: str, fn: Any) -> Result:
    t0 = time.monotonic()
    res = Result(title)
    try:
        fn(res)
    except SystemExit as e:  # a config vulnflow refuses
        res.error = str(e)
    except Exception as e:  # DT unreachable, HTTP errors: shown on the page, not raised
        res.error = f"{type(e).__name__}: {e}"
    res.seconds = round(time.monotonic() - t0, 1)
    return res


def stale_hosts(dt: DependencyTrack, machines: Path, inventory: Path, days: float = 2.0) -> Result:
    def go(res: Result) -> None:
        from vulnflow.machines import host_scans, last_pushes, project_name

        _, m = _load(machines, inventory)
        pushes = last_pushes(dt)
        now = time.time()
        for h in sorted(m.hosts.values(), key=lambda h: h.name):
            if not host_scans(h):
                continue
            seen = pushes.get(project_name(h))
            if seen is None:
                res.lines.append(f"never pushed  {h.name}")
                continue
            age = (now - seen) / 86400
            res.lines.append(
                f"{'STALE' if age > days else 'ok   '}  {h.name}: last push {age:.1f} days ago"
            )

    return _run("Hosts that stopped pushing SBOMs", go)


def triage(dt: DependencyTrack, machines: Path, inventory: Path, only: str = "") -> Result:
    def go(res: Result) -> None:
        from vulnflow.rules import apply_rules

        inv, m = _load(machines, inventory)
        rules = m.triage_rules
        if only:
            rules = {only: rules[only]} if only in rules else {}
        if not rules:
            res.lines.append("no triage rules")
            return
        rr = apply_rules(inv, dt, rules, apply=False)
        res.lines += [f"would  {x}" for x in rr.written]
        res.lines += [f"kept   {x} (triaged otherwise)" for x in rr.kept]
        res.lines += [f"kev    {x} (KEV-listed; allow_kev to include)" for x in rr.kev_skipped]
        res.lines += [f"expired {x}: set a new review_by" for x in rr.expired]
        res.lines += [f"unused {x}: matches no open finding" for x in rr.unused]
        res.lines += [f"error  {x}" for x in rr.errors]
        if rr.already:
            res.lines.append(f"{rr.already} finding(s) already in the rule's state")

    return _run(f"Triage rule {only}" if only else "Triage rules (dry run)", go)


def suggestions(dt: DependencyTrack, machines: Path, inventory: Path) -> Result:
    def go(res: Result) -> None:
        from vulnflow.subscriptions import suggest

        inv, _ = _load(machines, inventory)
        res.text = suggest(inv, dt)

    return _run("Subscription suggestions", go)
