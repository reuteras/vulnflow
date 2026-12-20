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
- `not-loaded` (phase 3): a container image's OS package (LOADED_PURLS) that ships a shared
  library and that no sample saw loaded for at least NOT_LOADED_DAYS with at least
  NOT_LOADED_SAMPLES samples, and that no on-demand program, module or plugin in the image
  could load (the agent's rule LOADED_RULE: samples can't see what runs between them). The
  agent's sampler and daily run put that in the image's `vulnflow-loaded` data component
  (`window`, `rule`, `never:<n>` purls without qualifiers, or `unjudged`); a list made by
  another rule (an older agent) counts as unjudged. It is read once per container project
  and round, and only on an agent's own project
  (machines.agent_project): in anyone else's SBOM it is the uploader's claim. A Debian
  package's finding needs the round's tracker, so that `end-of-life` is never held back
  for this reason either. The component's data per project goes to the file's `images`,
  for the report's slimming section.

The file is bind-mounted from the host into dt2dojo like fixes.json (the host's `report`,
`priorities` and TUI read it), so it is rewritten **in place** (`fixfile.write`). Keys are
`<component uuid>|<VULN ID>`: DT's component UUIDs belong to one project, and every view's
row carries both. `since` is the first round that held the finding back for that reason.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from .brewfix import prop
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
REASONS = ("client", *(f"debian-{u}" for u in HELD_URGENCIES), "not-loaded")
REASON_TEXT = {
    "client": "client, neither KEV nor P1",
    "debian-unimportant": "Debian unimportant",
    "not-loaded": "never loaded in the container",
}
LOADED_COMPONENT = "vulnflow-loaded"  # the agent's data component (#225 phase 3)
NOT_LOADED_DAYS = 7
NOT_LOADED_SAMPLES = 3
# The agent's LOADED_RULE this server trusts: its never list leaves out what an on-demand
# program, module or plugin could load. Agents before it listed those too.
LOADED_RULE = "2"
LOADED_PURLS = ("pkg:deb/", "pkg:apk/", "pkg:rpm/")  # a language package loads on import


def key(component_uuid: str, vuln_id: str) -> str:
    return f"{component_uuid}|{vuln_id.upper()}"


def purl_key(purl: str) -> str:
    """A package URL without qualifiers or subpath, as the agent lists them."""
    return purl.split("?", 1)[0].split("#", 1)[0]


@dataclass
class Loaded:
    """An image's `vulnflow-loaded` component, as the agent uploaded it."""

    samples: int = 0
    first: str = ""
    last: str = ""
    judged: int = 0
    never: frozenset[str] = frozenset()
    unjudged: str = ""

    @classmethod
    def from_props(cls, props: list[dict[str, Any]]) -> Loaded | None:
        window = prop(props, "vulnflow:loaded:window").split()
        if len(window) != 3 or not window[0].isdigit():
            return None
        never: set[str] = set()
        for p in props:
            name = f"{p.get('groupName') or ''}:{p.get('propertyName') or ''}"
            if name.startswith("vulnflow:loaded:never:"):
                never.update(str(p.get("propertyValue") or "").split())
        judged = prop(props, "vulnflow:loaded:judged")
        unjudged = prop(props, "vulnflow:loaded:unjudged")
        if not unjudged and prop(props, "vulnflow:loaded:rule") != LOADED_RULE:
            unjudged = f"agent before loaded rule {LOADED_RULE}: update it"
        return cls(
            int(window[0]),
            window[1],
            window[2],
            int(judged) if judged.isdigit() else 0,
            frozenset(never),
            unjudged,
        )

    @classmethod
    def from_json(cls, e: dict[str, Any]) -> Loaded:
        """What to_json wrote (held-back.json's `images`)."""
        return cls(
            int(e.get("samples") or 0),
            str(e.get("first") or ""),
            str(e.get("last") or ""),
            int(e.get("judged") or 0),
            frozenset(str(x) for x in e.get("never") or []),
            str(e.get("unjudged") or ""),
        )

    def long_enough(self, today: date) -> bool:
        try:
            first = date.fromisoformat(self.first)
        except ValueError:
            return False
        return self.samples >= NOT_LOADED_SAMPLES and (today - first).days >= NOT_LOADED_DAYS

    def not_loaded(self, purl: str, today: date) -> bool:
        return (
            purl.startswith(LOADED_PURLS)
            and not self.unjudged
            and self.long_enough(today)
            and purl_key(purl) in self.never
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "samples": self.samples,
            "first": self.first,
            "last": self.last,
            "judged": self.judged,
            "never": sorted(self.never),
            "unjudged": self.unjudged,
        }


# ---- slimming (#225 phase 3): what the report, `vulnflow fixes` and /fixes list -------
SLIM_QUIET_MAX = 50  # never-loaded packages without findings named per image


def package_name(purl: str) -> str:
    """`pkg:deb/debian/libcurl4t64@8.14.1-2` -> `libcurl4t64`."""
    return purl.rsplit("/", 1)[-1].split("@", 1)[0]


@dataclass
class SlimImage:
    """One image's packages its containers never loaded: candidates to remove from it.
    `packages`: (purl, findings held back as not loaded), most findings first; `quiet`: the
    other never-loaded packages, by name."""

    project_uuid: str
    project: str
    version: str
    team: str
    judged: int
    never: int
    packages: list[tuple[str, int]] = field(default_factory=list)
    quiet: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        return f"{self.project}@{self.version}" if self.version else self.project

    @property
    def findings(self) -> int:
        return sum(n for _, n in self.packages)

    def sort_key(self) -> tuple[int, int, str]:
        return (-self.findings, -self.never, self.label)

    def to_json(self) -> dict[str, Any]:
        return {
            "project_uuid": self.project_uuid,
            "image": self.label,
            "team": self.team,
            "judged": self.judged,
            "never": self.never,
            "findings": self.findings,
            "packages": [[package_name(p), p, n] for p, n in self.packages],
            "quiet": self.quiet[:SLIM_QUIET_MAX],
        }


@dataclass
class Slimming:
    """Per image, from the last round's held-back.json (`images` and `entries`): the judged
    images with never-loaded packages, most findings removed first, and the counts."""

    images: list[SlimImage] = field(default_factory=list)
    judged: int = 0
    unjudged: int = 0
    sampling: int = 0
    by_team: dict[str, Counter[str]] = field(default_factory=dict)  # team -> judged/unjudged/sampling

    @property
    def never(self) -> int:
        return sum(i.never for i in self.images)

    @property
    def findings(self) -> int:
        return sum(i.findings for i in self.images)

    def for_team(self, team: str) -> Slimming:
        """Only `team`'s images and counts ("" keeps all)."""
        if not team:
            return self
        n = self.by_team.get(team, Counter())
        return Slimming(
            images=[i for i in self.images if i.team == team],
            judged=n["judged"],
            unjudged=n["unjudged"],
            sampling=n["sampling"],
            by_team={team: n},
        )


def slimming(
    images: dict[str, dict[str, Any]], entries: dict[str, dict[str, str]], today: date
) -> Slimming:
    """Slimming from held-back.json: an image counts as judged once its samples are
    long enough (Loaded.long_enough) and nothing made it unjudged."""
    held: dict[str, Counter[str]] = {}
    for e in entries.values():
        if e.get("reason") == "not-loaded" and e.get("package"):
            held.setdefault(str(e.get("project_uuid")), Counter())[str(e["package"])] += 1
    out = Slimming()
    for uuid, e in images.items():
        if not isinstance(e, dict):
            continue
        loaded, team = Loaded.from_json(e), str(e.get("team", ""))
        state = "unjudged" if loaded.unjudged else "judged" if loaded.long_enough(today) else "sampling"
        out.by_team.setdefault(team, Counter())[state] += 1
        if state != "judged":
            out.unjudged += state == "unjudged"
            out.sampling += state == "sampling"
            continue
        out.judged += 1
        if not loaded.never:
            continue
        mine = held.get(str(uuid), Counter())
        packages = sorted(
            ((p, n) for p, n in mine.items() if p in loaded.never), key=lambda x: (-x[1], x[0])
        )
        quiet = sorted(package_name(p) for p in loaded.never if p not in mine)
        out.images.append(
            SlimImage(str(uuid), str(e.get("project", "?")), str(e.get("version", "")), team,
                      loaded.judged, len(loaded.never), packages, quiet)
        )  # fmt: skip
    out.images.sort(key=SlimImage.sort_key)
    return out


def slim_lines(slim: Slimming, top: int = 0) -> list[str]:
    """`vulnflow fixes`' block: per image, the packages to remove and what that closes."""
    if not (slim.images or slim.unjudged or slim.sampling):
        return []
    out = [
        f"Slim an image ({len(slim.images)}): packages the containers never loaded in "
        f"{NOT_LOADED_DAYS}+ days; removing them closes their findings for real"
    ]
    shown = slim.images[:top] if top else slim.images
    for i in shown:
        out.append(f"      {i.findings:4} finding(s)  remove     {i.label} (team {i.team})")
        for purl, n in i.packages:
            out.append(f"              {package_name(purl)}: {n} finding(s)  {purl}")
        if i.quiet:
            more = len(i.quiet) - SLIM_QUIET_MAX
            names = ", ".join(i.quiet[:SLIM_QUIET_MAX]) + (f", +{more} more" if more > 0 else "")
            out.append(f"              no findings, never loaded: {names}")
        out.append(f"              {i.never} of {i.judged} packages with a shared library never loaded")
    if len(shown) < len(slim.images):
        out.append(f"... {len(slim.images) - len(shown)} more image(s); --top 0 lists all")
    if slim.unjudged or slim.sampling:
        out.append(
            f"  not judged: {slim.unjudged} image(s) (a healthcheck that runs another program, "
            f"or rootless podman); still sampling: {slim.sampling}"
        )
    return out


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
    package: str = ""  # not-loaded: the purl without qualifiers


@dataclass
class HoldBack:
    """One round's decisions. `ranker` gives tiers and the KEV index; `tracker` is the
    round's debian.DebianTracker (or None); `clients` the client projects' names; `dt` the
    DependencyTrack client the `vulnflow-loaded` components are read with (None: no
    `not-loaded`); `trusted` machines.agent_project: the component is read only on an
    agent's own project (None trusts none). Anyone with BOM upload (a CI key) can put a
    `vulnflow-loaded` component in their own SBOM, and DT can't show us a project's teams
    without ACCESS_MANAGEMENT (security audit 2026-12-08, finding 1)."""

    ranker: Any
    tracker: Any = None
    clients: frozenset[str] = frozenset()
    dt: Any = None
    trusted: Callable[[str, str], bool] | None = None
    today: date = field(default_factory=date.today)
    held: dict[str, Held] = field(default_factory=dict)
    images: dict[str, dict[str, Any]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    _tracker_ok: bool | None = None
    _loaded: dict[str, Loaded | None] = field(default_factory=dict)

    def _urgency(self, f: dict[str, Any]) -> str | None:
        """Debian's urgency for a Debian package's finding: "" when the tracker has none,
        None when it is not Debian's or the tracker can't say (not loaded, no CVE)."""
        if self.tracker is None or self._tracker_ok is False:
            return None
        parsed = parse_deb_purl(str((f.get("component") or {}).get("purl") or ""))
        cve = cve_id(str((f.get("vulnerability") or {}).get("vulnId") or ""))
        if parsed is None or not cve or not parsed[1]:
            return None
        if self._tracker_ok is None:
            try:
                self.tracker.index()
                self._tracker_ok = True
            except Exception as e:  # forward everything rather than guess
                self._tracker_ok = False
                self.errors.append(f"Debian tracker: {e}; Debian findings all forwarded")
                return None
        info = self.tracker.lookup(cve, parsed[0], parsed[1])
        return info.urgency if info is not None else ""

    def loaded(self, p: DTProject, team: str) -> Loaded | None:
        """The project's `vulnflow-loaded` component (once per round), None without one."""
        if p.uuid in self._loaded:
            return self._loaded[p.uuid]
        found: Loaded | None = None
        is_agents = self.trusted is not None and self.trusted(p.name, p.version or "")
        if self.dt is not None and p.name.startswith("container:") and is_agents:
            try:
                comp = next(iter(self.dt.components_named(p.uuid, LOADED_COMPONENT)), None)
                if comp is not None:
                    props = self.dt.component_properties_or_none(str(comp.get("uuid")))
                    found = Loaded.from_props(props or [])
            except Exception as e:  # forward rather than guess
                self.errors.append(f"{p.name}@{p.version}: {LOADED_COMPONENT}: {e}")
        self._loaded[p.uuid] = found
        if found is not None:
            self.images[p.uuid] = {
                "project": p.name,
                "version": p.version or "",
                "team": team,
                **found.to_json(),
            }
        return found

    def _not_loaded(self, p: DTProject, f: dict[str, Any], team: str, urgency: str | None) -> bool:
        purl = str((f.get("component") or {}).get("purl") or "")
        if not purl or (purl.startswith("pkg:deb/") and (urgency is None or urgency == "end-of-life")):
            return False  # a Debian finding only with the tracker's word that it isn't EOL
        found = self.loaded(p, team)
        return found is not None and found.not_loaded(purl, self.today)

    def reason(self, p: DTProject, f: dict[str, Any], team: str) -> str:
        """Why this finding is held back, "" to forward it. Ranks it for `team` (the
        record finding-watch reads), so the caller must not rank it again."""
        verdict = self.ranker.rank(p, f, team)
        if kev_id(self.ranker.kev, f.get("vulnerability") or {}):
            return ""
        if is_hidden(p.name, verdict.tier, False, self.clients):
            return "client"
        urgency = self._urgency(f)
        if urgency in HELD_URGENCIES:
            return f"debian-{urgency}"
        if self._not_loaded(p, f, team, urgency):
            return "not-loaded"
        return ""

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
                package = purl_key(str(c.get("purl") or "")) if why == "not-loaded" else ""
                self.held[key(component, str(v.get("vulnId") or ""))] = Held(
                    p.uuid, p.name, team, why, matrix, package=package
                )
        if p.name.startswith("container:"):
            self.loaded(p, team)  # the slimming section lists images without findings too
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
    images: dict[str, dict[str, Any]] | None = None,
) -> None:
    """Record this round's decisions. `failed` holds the project UUIDs whose export or
    import failed this round and `team:<key>` for a team whose projects couldn't be listed:
    their previous entries stay. `since` carries over while the reason stays the same.
    `images`: {project UUID: the image's loaded data} (HoldBack.images)."""
    today = today or date.today()
    before = HeldRecord.load(path)
    old = before.entries
    out: dict[str, dict[str, str]] = {}
    kept_images = {
        u: e for u, e in before.images.items() if u in failed or f"team:{e.get('team')}" in failed
    }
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
            **({"package": h.package} if h.package else {}),
        }
    doc = {
        "format": FORMAT,
        "generated": today.isoformat(),
        "findings": out,
        "images": {**kept_images, **(images or {})},
    }
    write_in_place(path, doc)


@dataclass
class HeldRecord:
    """What the last round held back, for the views."""

    entries: dict[str, dict[str, str]] = field(default_factory=dict)
    problem: str = ""
    images: dict[str, dict[str, Any]] = field(default_factory=dict)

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
        found, images = doc.get("findings"), doc.get("images")
        return cls(
            entries=found if isinstance(found, dict) else {},
            images=images if isinstance(images, dict) else {},
        )

    def reason(self, component_uuid: str, vuln_id: str, kev: bool = False) -> str:
        """The reason a view leaves this finding out, "" to show it (always for KEV)."""
        if kev or not component_uuid:
            return ""
        return str((self.entries.get(key(component_uuid, vuln_id)) or {}).get("reason") or "")
