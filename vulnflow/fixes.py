"""Open findings grouped by what to change and what that closes (#208).

The count of open findings grows with the number of machines; the work grows with the
number of distinct changes. On 2026-12-02 about 1,600 findings came down to a handful of
actions after a day of triage, because most were one fact copied many times. This module
turns the open findings (the rows `findrows.load_findings` gives the TUI, or the report's
`OpenFinding`s) into those actions:

- **package**: a Debian package on a host with a fixed version in its release (Debian
  tracker, as `vulnflow debian`): "libxml2 (trixie) -> <fixed version>", across
  every host that has it.
- **image**: everything with a known fix in one container image, Debian packages
  included: the image is updated or rebuilt as a whole, nothing is patched inside it.
- **dependency**: a non-Debian component on a host (a Go module in a binary, a Python
  package) with a fixed version, per component version and fix, across hosts; the binary
  that carries it is where to look (`vulnflow where`, `fixes --paths`).

What has no action is only counted: Debian `no-fix` (waiting for Debian), findings Debian
says are already fixed (`debian-auto` closes those), no fixed version recorded anywhere,
and Debian findings the tracker couldn't classify.

What needs action (#209) is a fix that closes a P1/P2 or KEV finding (`needs_action`), and
a P1/P2 or KEV finding that has no fix (`urgent_without_fix`: a mitigation or an accepted
risk). The rest is the long tail: listed by `vulnflow fixes`, counted in the reports.

Fix versions come from Dependency-Track's record of the vulnerability (the ranges of its
affected packages, `patches.dt_fixed_versions`; GitHub and OSV have them, NVD has none),
and with `osv` from osv.dev by package URL like `patches --osv`, which sends package URLs
to an outside service and is therefore opt-in. Whether a newer upstream release already
contains the fix (a binary that still bundles an old module) is not checked: that would
need a request per product.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any, Protocol

from . import debver
from .clients import OSV, DependencyTrack
from .debian import fix_action, installed_version, parse_deb_purl
from .patches import UNKNOWN_VERSIONS, cve_id, dt_fixed_versions, is_debian_package, is_go_pseudo_version
from .ranking import VectorCache
from .versions import recommend, version_key

log = logging.getLogger(__name__)

# the buckets that are counted, not listed
NO_FIX = "Debian has no fix yet"
ALREADY_FIXED = "Debian says already fixed (debian-auto closes them)"
NOT_RECORDED = "no fixed version recorded"
NOT_CLASSIFIED = "Debian package the tracker couldn't classify"
PSEUDO = "Go module built from a commit (pseudo-version): every advisory matches, check its date"
BUCKETS = (NO_FIX, ALREADY_FIXED, NOT_RECORDED, NOT_CLASSIFIED, PSEUDO)
# waiting for somebody else to ship a fix (the reports' patch-speed table counts these)
UPSTREAM = (NO_FIX, NOT_RECORDED, PSEUDO)
ACTION_TIER = 2  # P1/P2 (and KEV) need action; P3/P4 are the long tail


class Row(Protocol):
    """What a finding needs here: findrows.FindingRow and report.OpenFinding have it."""

    @property
    def team(self) -> str: ...
    @property
    def project(self) -> str: ...
    @property
    def project_version(self) -> str: ...
    @property
    def component(self) -> str: ...
    @property
    def version(self) -> str: ...
    @property
    def vuln_id(self) -> str: ...
    @property
    def severity(self) -> str: ...
    @property
    def tier(self) -> int: ...
    @property
    def purl(self) -> str: ...
    @property
    def source(self) -> str: ...


@dataclass
class Fix:
    kind: str  # package | image | dependency
    title: str
    rows: list[Any] = field(default_factory=list)
    changes: dict[str, str] = field(default_factory=dict)  # "component version" -> fix (images)
    kev: bool = False
    key: str = ""  # kind|what it changes, without the fix version: stays while the fix waits

    @property
    def findings(self) -> int:
        return len(self.rows)

    @property
    def projects(self) -> list[str]:
        return sorted({_where(r) for r in self.rows})

    @property
    def teams(self) -> list[str]:
        return sorted({r.team for r in self.rows})

    @property
    def tier(self) -> int:
        """The most urgent tier among its findings; 0 when none is ranked."""
        tiers = [r.tier for r in self.rows if r.tier]
        return min(tiers) if tiers else 0

    @property
    def needs_action(self) -> bool:
        return self.kev or 0 < self.tier <= ACTION_TIER

    def sort_key(self) -> tuple[bool, int, int, str]:
        return (not self.kev, self.tier or 9, -self.findings, self.title)

    def to_json(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "fix": self.title,
            "changes": [f"{c} -> {v}" for c, v in sorted(self.changes.items())],
            "findings": self.findings,
            "projects": self.projects,
            "teams": self.teams,
            "tier": self.tier,
            "kev": self.kev,
            "vulnerabilities": sorted({r.vuln_id for r in self.rows}),
        }


@dataclass
class Fixes:
    groups: list[Fix]
    buckets: dict[str, int]
    errors: list[str]
    waiting: dict[str, list[Any]] = field(default_factory=dict)  # bucket -> its findings

    @property
    def total(self) -> int:
        return sum(g.findings for g in self.groups) + sum(self.buckets.values())

    def to_json(self) -> dict[str, Any]:
        return {
            "fixes": [g.to_json() for g in self.groups],
            "waiting": dict(self.buckets),
            "errors": self.errors,
        }

    def needs_action(self) -> list[Fix]:
        """The fixes that close a P1/P2 or KEV finding, most urgent first."""
        return [g for g in self.groups if g.needs_action]

    def urgent_without_fix(self, is_kev: Callable[[Any], bool]) -> list[Any]:
        """P1/P2 and KEV findings with no fix to apply (a mitigation or an accepted risk),
        not counting those Debian says are fixed already (debian-auto closes them), and of
        those waiting for Debian only the KEV ones: the rest have nothing to do until the
        fix lands, and become a package fix then (#209, "Debian no-fix out of the
        headline"; `urgent_waiting_for_debian` counts them)."""
        return [
            r
            for name, rows in self.waiting.items()
            if name != ALREADY_FIXED
            for r in rows
            if is_kev(r) or (name != NO_FIX and 0 < r.tier <= ACTION_TIER)
        ]

    def urgent_waiting_for_debian(self, is_kev: Callable[[Any], bool]) -> int:
        """P1/P2 findings that wait for a Debian fix (not KEV: those are listed)."""
        return sum(
            1 for r in self.waiting.get(NO_FIX, []) if not is_kev(r) and 0 < r.tier <= ACTION_TIER
        )


def _where(r: Row) -> str:
    return f"{r.project}@{r.project_version}" if r.project_version else r.project


def _is_image(r: Row) -> bool:
    return r.project.startswith("container:")


class FixLookup:
    """Fixed versions per finding, each vulnerability (and OSV package) read once."""

    def __init__(
        self,
        dt: DependencyTrack | None,
        tracker: Any = None,
        osv: OSV | None = None,
        records: VectorCache | None = None,
    ):
        """`records`: read the vulnerability records through ranking's cache on disk
        (dt2dojo's fixes file, #216) instead of once per run from DT."""
        self.dt, self.tracker, self.osv, self.records = dt, tracker, osv, records
        self.errors: list[str] = []
        self._records: dict[tuple[str, str], dict[str, Any]] = {}
        self._osv: dict[str, list[dict[str, Any]]] = {}

    def debian(self, r: Row) -> tuple[str, str, str]:
        """(action as debian.fix_action, "package (release)", fixed version)."""
        parsed = parse_deb_purl(r.purl)
        cve = cve_id(r.vuln_id)
        if self.tracker is None or parsed is None or not cve or not parsed[1]:
            return "unknown", "", ""
        try:
            info = self.tracker.lookup(cve, parsed[0], parsed[1])
        except Exception as e:  # no tracker file and no download: classify nothing
            self.errors.append(f"Debian tracker: {e}")
            self.tracker = None
            return "unknown", "", ""
        if info is None:
            return "unknown", "", ""
        action = fix_action(installed_version(r.purl, r.version), info.status, info.fixed)
        return action, f"{info.package} ({info.release})", info.fixed

    def other(self, r: Row) -> str:
        """The version to go to (or the fixed versions), "" when none is known."""
        patched = self._dt_patched(r)
        if not patched and self.osv is not None and r.purl:
            if r.version.strip().lower() in UNKNOWN_VERSIONS:
                return ""  # every advisory "matches" these; see patches.py
            patched = OSV.fixed_in(self._osv_vulns(r.purl), r.vuln_id, r.component)
        if not patched:
            return ""
        return recommend(r.version, patched) or ", ".join(patched)

    def _dt_patched(self, r: Row) -> list[str]:
        if not r.source or not r.vuln_id:
            return []
        if self.records is not None:
            out = self.records.fixed_versions(r.source, r.vuln_id, r.purl)
            self.errors += [e for e in self.records.errors if e not in self.errors]
            return out
        if self.dt is None:
            return []
        key = (r.source, r.vuln_id)
        if key not in self._records:
            try:
                self._records[key] = self.dt.vulnerability(r.source, r.vuln_id) or {}
            except Exception as e:
                self.errors.append(f"{r.source}/{r.vuln_id}: {e}")
                self._records[key] = {}
        return dt_fixed_versions(self._records[key], r.purl)

    def _osv_vulns(self, purl: str) -> list[dict[str, Any]]:
        if purl not in self._osv:
            try:
                self._osv[purl] = (self.osv.vulns_for(purl) if self.osv else None) or []
            except Exception as e:
                self.errors.append(f"OSV {purl}: {e}")
                self._osv[purl] = []
        return self._osv[purl]


def _higher(a: str, b: str, debian: bool) -> str:
    """The later of two fixed versions ("" counts as nothing): one change has to close
    every advisory on the same component version, so it goes to the highest fix."""
    if not a or not b:
        return a or b
    if debian:
        return a if debver.compare(a, b) >= 0 else b
    ka, kb = version_key(a), version_key(b)
    if ka is None or kb is None:
        return max(a, b)
    return a if ka >= kb else b


def group_fixes(rows: Iterable[Row], lookup: FixLookup, is_kev: Callable[[Any], bool]) -> Fixes:
    """One Fix per Debian package on hosts (package and release), per container image, and
    per component version elsewhere; each change goes to the highest fixed version any of
    its findings needs."""
    groups: dict[tuple[str, ...], Fix] = {}
    waiting: dict[str, list[Any]] = {name: [] for name in BUCKETS}
    for r in rows:
        debian = is_debian_package(r.purl)
        if debian:
            action, package, change = lookup.debian(r)
            if action != "update":
                bucket = {"no-fix": NO_FIX, "fixed": ALREADY_FIXED}.get(action, NOT_CLASSIFIED)
                waiting[bucket].append(r)
                continue
        else:
            if is_go_pseudo_version(r.purl, r.version):
                waiting[PSEUDO].append(r)
                continue
            change = lookup.other(r)
            if not change:
                waiting[NOT_RECORDED].append(r)
                continue
            package = f"{r.component} {r.version}"
        if _is_image(r):
            key = ("image", _where(r))
            g = groups.setdefault(key, Fix("image", f"{_where(r)}: update or rebuild the image"))
            what = f"{r.component} {r.version}"
        else:
            key = ("package" if debian else "dependency", package)
            g = groups.setdefault(key, Fix(key[0], package))
            what = package
        g.key = "|".join(key)
        g.changes[what] = _higher(g.changes.get(what, ""), change, debian)
        g.rows.append(r)
        g.kev = g.kev or is_kev(r)
    for g in groups.values():  # a host fix's title is its one change
        if g.kind != "image":
            ((what, change),) = g.changes.items()
            g.title, g.changes = f"{what} -> {change}", {}
    ordered = sorted(groups.values(), key=Fix.sort_key)
    waiting = {k: v for k, v in waiting.items() if v}
    return Fixes(ordered, {k: len(v) for k, v in waiting.items()}, lookup.errors, waiting)


def text_lines(fx: Fixes, top: int = 0, paths: Callable[[Fix], list[str]] | None = None) -> list[str]:
    """The `fixes` command's output and the TUI tab: one block per fix, then the counts."""
    listed = sum(g.findings for g in fx.groups)
    out = [
        f"{len(fx.groups)} fix(es) close {listed} of {fx.total} open finding(s); "
        f"{fx.total - listed} have nothing to do yet"
    ]
    shown = fx.groups[:top] if top else fx.groups
    urgent = sum(1 for g in fx.groups if g.needs_action)
    for i, g in enumerate(shown):
        if i == 0 and urgent:
            out.append(f"Needs action ({urgent}: closes a P1/P2 or KEV finding):")
        if i == urgent:
            out.append("Lower priority (P3/P4):")
        tier = f"P{g.tier}" if g.tier else "  "
        kev = " KEV" if g.kev else ""
        out.append(f"{tier}{kev}  {g.findings:4} finding(s)  {g.kind:10} {g.title}")
        for c, v in sorted(g.changes.items()):
            out.append(f"              {c} -> {v}")
        projects = g.projects
        listing = ", ".join(projects[:4]) + (f", +{len(projects) - 4} more" if len(projects) > 4 else "")
        out.append(f"              in {listing} (team {', '.join(g.teams)})")
        for p in paths(g) if paths is not None else []:
            out.append(f"              on disk: {p}")
    if len(shown) < len(fx.groups):
        out.append(f"... {len(fx.groups) - len(shown)} more fix(es); --top 0 lists all")
    if fx.buckets:
        out.append("Nothing to do yet:")
        out += [f"  {n:5}  {name}" for name, n in fx.buckets.items()]
    out += [f"error {e}" for e in fx.errors[:5]]
    return out
