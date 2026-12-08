"""Findings that are not forwarded because they can't affect us (#225).

Dependency-Track stays the full inventory: nothing here writes to DT or suppresses anything.
Every dt2dojo round decides again, per finding of its FPF export, whether it goes on to
DefectDojo; `split` returns the kept export and why each other finding was held back. The
round then

- re-imports only the kept findings, so `close_old_findings` closes a held-back finding that
  was open in DefectDojo; before that reads as "fixed", `dojo_tiers.apply_tiers` tags it
  `vulnflow-held-back` plus `held-back-<reason>` (and takes both tags off a finding that is
  forwarded again, which the re-import reopens);
- writes the decisions to `data/held-back.json` (`write`), which the views that show "what
  could affect us" read (`HeldRecord`): finding-watch holds them, the reports, `priorities`,
  the TUI and the fixes file leave them out and count them by reason.

A finding is held back only for a reason in REASONS, and never when a KEV catalog lists it
(its id or an alias, `intel.kev_id`). Without a ranker (no KEV index) nothing is held back.

Reasons today:

- `client`: a client machine's finding that is neither KEV-listed nor P1 (#213,
  `compliance.is_hidden`);
- `debian-unimportant`: the Debian security tracker's urgency for the finding's CVE, source
  package and release. Only with the round's tracker loaded; if it can't load, everything
  is forwarded. `end-of-life` (no security support for the package in that release) is
  forwarded on purpose: such a finding is to be handled or accepted, not hidden.

The file is bind-mounted from the host into dt2dojo like fixes.json (the host's `report`,
`priorities` and TUI read it), so it is rewritten **in place** (`fixfile.write`). Keys are
`<component uuid>|<VULN ID>`: DT's component UUIDs belong to one project, and every view's
row carries both. `since` is the first round that held the finding back for that reason.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from .clients import DTProject
from .compliance import is_hidden
from .debian import parse_deb_purl
from .fixfile import write as write_in_place
from .intel import kev_id
from .patches import cve_id

FILE = "held-back.json"
FORMAT = 1
TAG = "vulnflow-held-back"
REASON_TAG = "held-back-"  # + reason
HELD_URGENCIES = ("unimportant",)  # Debian's; never end-of-life, see the module docstring
REASONS = ("client", *(f"debian-{u}" for u in HELD_URGENCIES))
REASON_TEXT = {
    "client": "client, neither KEV nor P1",
    "debian-unimportant": "Debian unimportant",
}


def key(component_uuid: str, vuln_id: str) -> str:
    return f"{component_uuid}|{vuln_id.upper()}"


def held_tags(tags: list[str]) -> list[str]:
    return [t for t in tags if t == TAG or t.startswith(REASON_TAG)]


@dataclass
class Held:
    project_uuid: str
    project: str
    team: str
    reason: str
    matrix: str = ""
    since: str = ""


@dataclass
class HoldBack:
    """One round's decisions. `ranker` gives tiers and the KEV index; `tracker` is the
    round's debian.DebianTracker (or None); `clients` the client projects' names."""

    ranker: Any
    tracker: Any = None
    clients: frozenset[str] = frozenset()
    held: dict[str, Held] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    _tracker_ok: bool | None = None

    def _debian(self, f: dict[str, Any]) -> str:
        if self.tracker is None or self._tracker_ok is False:
            return ""
        parsed = parse_deb_purl(str((f.get("component") or {}).get("purl") or ""))
        cve = cve_id(str((f.get("vulnerability") or {}).get("vulnId") or ""))
        if parsed is None or not cve or not parsed[1]:
            return ""
        if self._tracker_ok is None:
            try:
                self.tracker.index()
                self._tracker_ok = True
            except Exception as e:  # forward everything rather than guess
                self._tracker_ok = False
                self.errors.append(f"Debian tracker: {e}; Debian findings all forwarded")
                return ""
        info = self.tracker.lookup(cve, parsed[0], parsed[1])
        if info is None or info.urgency not in HELD_URGENCIES:
            return ""
        return "debian-" + info.urgency

    def reason(self, p: DTProject, f: dict[str, Any], team: str) -> str:
        """Why this finding is held back, "" to forward it. Ranks it for `team` (the
        record finding-watch reads), so the caller must not rank it again."""
        verdict = self.ranker.rank(p, f, team)
        if kev_id(self.ranker.kev, f.get("vulnerability") or {}):
            return ""
        if is_hidden(p.name, verdict.tier, False, self.clients):
            return "client"
        return self._debian(f)

    def split(self, fpf: bytes, p: DTProject, team: str) -> tuple[bytes, dict[str, str]]:
        """(the export with only the forwarded findings, {matrix: reason} of the others)."""
        doc = json.loads(fpf) or {}
        kept, held = [], {}
        for f in doc.get("findings") or []:
            why = self.reason(p, f, team)
            if not why:
                kept.append(f)
                continue
            c, v = f.get("component") or {}, f.get("vulnerability") or {}
            matrix = str(f.get("matrix") or v.get("matrix") or "")
            if matrix:
                held[matrix] = why
            component = str(c.get("uuid") or "") or _matrix_component(matrix)
            if component:
                self.held[key(component, str(v.get("vulnId") or ""))] = Held(
                    p.uuid, p.name, team, why, matrix
                )
        doc["findings"] = kept
        return json.dumps(doc).encode(), held


def _matrix_component(matrix: str) -> str:
    """DT's finding matrix is `<project>:<component>:<vulnerability>` UUIDs."""
    parts = matrix.split(":")
    return parts[1] if len(parts) == 3 else ""


def counts(reasons: Iterable[str]) -> dict[str, int]:
    return dict(Counter(r for r in reasons if r))


def summary(by_reason: dict[str, int]) -> str:
    """'3 held back (Debian unimportant: 2; client, neither KEV nor P1: 1)', "" if none."""
    n = sum(by_reason.values())
    if not n:
        return ""
    parts = "; ".join(f"{REASON_TEXT.get(r, r)}: {c}" for r, c in sorted(by_reason.items()))
    return f"{n} held back ({parts})"


def write(
    path: Path,
    held: dict[str, Held],
    failed: set[str],
    today: date | None = None,
) -> None:
    """Record this round's decisions. `failed` holds the project UUIDs whose export or
    import failed this round and `team:<key>` for a team whose projects couldn't be listed:
    their previous entries stay. `since` carries over while the reason stays the same."""
    today = today or date.today()
    old = HeldRecord.load(path).entries
    out: dict[str, dict[str, str]] = {}
    for k, e in old.items():
        if e.get("project_uuid") in failed or f"team:{e.get('team')}" in failed:
            out[k] = e
    for k, h in held.items():
        prev = old.get(k) or {}
        since = prev.get("since") if prev.get("reason") == h.reason else ""
        out[k] = {
            "project_uuid": h.project_uuid,
            "project": h.project,
            "team": h.team,
            "reason": h.reason,
            "matrix": h.matrix,
            "since": since or today.isoformat(),
        }
    write_in_place(path, {"format": FORMAT, "generated": today.isoformat(), "findings": out})


@dataclass
class HeldRecord:
    """What the last round held back, for the views."""

    entries: dict[str, dict[str, str]] = field(default_factory=dict)
    problem: str = ""

    @classmethod
    def load(cls, path: Path) -> HeldRecord:
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return cls()
        except OSError as e:
            return cls(problem=f"cannot read {path.name}: {e.strerror}")
        if not text.strip():
            return cls()  # created empty by vulnflow.sh, no round yet
        try:
            doc = json.loads(text)
        except ValueError:
            return cls(problem=f"{path.name} is being written; nothing held back this time")
        if not isinstance(doc, dict) or doc.get("format") != FORMAT:
            return cls(problem=f"{path.name} has an unknown format; nothing held back")
        found = doc.get("findings")
        return cls(entries=found if isinstance(found, dict) else {})

    def reason(self, component_uuid: str, vuln_id: str, kev: bool = False) -> str:
        """The reason a view leaves this finding out, "" to show it (always for KEV)."""
        if kev or not component_uuid:
            return ""
        return str((self.entries.get(key(component_uuid, vuln_id)) or {}).get("reason") or "")
