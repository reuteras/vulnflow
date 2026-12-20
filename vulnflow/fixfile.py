"""The fixes as a file, for the start page (#216).

The start page can't build the fix list per request: the Debian tracker is a ~90 MB
download and a few hundred MB to parse, a fix list needs a DT vulnerability record per
open advisory, and the page has only a read-only DT key and no `data/`. So every `dt2dojo`
round writes `data/fixes.json` (`update`), with the round's Debian tracker and ranking's
record cache on disk (`ranking.VectorCache`), and the page only reads it (`read`).

The findings are those of the reports (`report.collect_findings`, ranked with
machines.toml's context), without the clients' findings that are neither KEV nor P1
(#213), grouped by `fixes.group_fixes`. The file is per team, so the page shows each person
only their teams' places:

    {"format": 1, "at": "2026-12-02T10:30:00+00:00", "tracker_age_days": 0.4,
     "fixes": [{"kind": "package", "fix": "libxml2 (trixie) -> 2.9.14-1", "changes": [],
                "tier": 2, "kev": false, "needs_action": true,
                "vulnerabilities": ["DEBIAN-CVE-2026-1"],
                "sources": {"DEBIAN-CVE-2026-1": "OSV"},
                "links": [["Debian tracker", "https://tracker.debian.org/pkg/libxml2"]],
                "teams": {"sysadm": {"findings": 2, "projects": ["host:web1@13", ...],
                                     "components": {"host:web1@13": "<DT component uuid>"}}}}],
     "without_fix": [{"vuln_id": "CVE-...", "component": "openssl", "version": "3.0.15",
                      "tier": 1, "kev": true, "why": "no fixed version recorded",
                      "source": "NVD", "links": [...],
                      "teams": {"sysadm": ["host:web1@13"]}}],
     "waiting": {"Debian has no fix yet": {"sysadm": 12}},
     "slimming": {"images": [{"project_uuid": "<DT project uuid>",
                              "image": "container:ghcr.io/x/app@1.2+web1", "team": "dev",
                              "judged": 40, "never": 12, "findings": 9,
                              "packages": [["libxml2", "pkg:deb/debian/libxml2@2.9.14", 7]],
                              "quiet": ["libgdbm6", ...]}],
                   "counts": {"dev": {"judged": 3, "unjudged": 1, "sampling": 0}}},
     "errors": []}

`without_fix` is what the reports call P1/P2 or KEV findings without a fix
(`Fixes.urgent_without_fix`), one entry per vulnerability and component version.

`slimming` (#225 phase 3) is the "remove from image" kind of fix: per image, the packages
its containers never loaded (`holdback.slimming`, from the round's `data/held-back.json`),
with the open findings each one carries, most first; `quiet` names the other
never-loaded packages (at most `holdback.SLIM_QUIET_MAX`). Those findings are forwarded
and also among `fixes` (a sample can miss a library loaded now and then, so never-loaded
is advice, not a reason to hold a finding back). `counts` says per team how
many images were judged, not judged and still sampling. An addition to format 1.

`links` say where the component is made (`purllinks`): from the package URLs, and
for an image from its name and the OCI labels the agent keeps in its `vulnflow-image`
component (two DT requests per image fix, failures counted, never a failed round).
`sources` and `components` let the page link to Dependency-Track's vulnerability and
component pages; the page builds those links from its own browser-facing URLs. The fields
are additions to format 1: a page that doesn't know them shows no links.

The file is bind-mounted from the host into dt2dojo (read-write) and the page (read-only),
which pins its inode: it is rewritten **in place**, never replaced by a rename. A reader
can therefore catch it half-written; `read` tries again and then says so. A round whose
findings list is incomplete leaves the old file alone.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import purllinks
from .fixes import Fix, Fixes

if TYPE_CHECKING:
    from .holdback import Slimming

FILE = "fixes.json"
FORMAT = 1
WITHOUT_FIX_MAX = 200  # P1/P2/KEV findings without a fix kept in the file
READ_TRIES = 3


LINKS_MAX = 6  # upstream links per fix


def _place(r: Any) -> str:
    return f"{r.project}@{r.project_version}" if r.project_version else r.project


def _team_places(rows: list[Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for r in rows:
        t = out.setdefault(r.team, {"findings": 0, "projects": set(), "components": {}})
        t["findings"] += 1
        t["projects"].add(_place(r))
        if getattr(r, "component_uuid", ""):
            t["components"].setdefault(_place(r), r.component_uuid)
    return {
        k: {
            "findings": v["findings"],
            "projects": sorted(v["projects"]),
            "components": dict(sorted(v["components"].items())),
        }
        for k, v in sorted(out.items())
    }


ImageLabels = Callable[[str], list[purllinks.Link]]  # project uuid -> its label links


def image_labels(dt: Any, errors: list[str]) -> ImageLabels:
    """The `vulnflow-image` component's source/url labels of a container project, read once
    per project; a failure is counted in `errors` and gives no links."""
    from .brewfix import prop

    cache: dict[str, list[purllinks.Link]] = {}

    def get(project_uuid: str) -> list[purllinks.Link]:
        if not project_uuid:
            return []
        if project_uuid not in cache:
            links: list[purllinks.Link] = []
            try:
                comp = next(iter(dt.components_named(project_uuid, purllinks.IMAGE_COMPONENT)), None)
                if comp is not None:
                    props = dt.component_properties_or_none(str(comp.get("uuid"))) or []
                    links = purllinks.label_links(
                        prop(props, purllinks.IMAGE_SOURCE), prop(props, purllinks.IMAGE_URL)
                    )
            except Exception as e:
                errors.append(f"image labels: {e}")
            cache[project_uuid] = links
        return cache[project_uuid]

    return get


def fix_links(g: Fix, labels: ImageLabels | None = None) -> list[purllinks.Link]:
    """Where the fix's components are made: an image's labels and registry first, then
    each package URL's page."""
    out: list[purllinks.Link] = []
    if g.kind == "image" and g.rows:
        r = g.rows[0]
        if labels is not None:
            out += labels(getattr(r, "project_uuid", ""))
        out += purllinks.image_links(r.project.removeprefix("container:"))
        return purllinks.dedupe(out, LINKS_MAX)  # its packages are the image's business
    for r in g.rows:
        out += purllinks.purl_links(r.purl)
    return purllinks.dedupe(out, LINKS_MAX)


def _fix(g: Fix, labels: ImageLabels | None = None) -> dict[str, Any]:
    return {
        "kind": g.kind,
        "fix": g.title,
        "changes": [f"{c} -> {v}" for c, v in sorted(g.changes.items())],
        "tier": g.tier,
        "kev": g.kev,
        "needs_action": g.needs_action,
        "vulnerabilities": sorted({r.vuln_id for r in g.rows}),
        "sources": {r.vuln_id: r.source for r in sorted(g.rows, key=lambda x: x.vuln_id) if r.source},
        "links": [list(link) for link in fix_links(g, labels)],
        "carrier": g.carrier,
        "teams": _team_places(g.rows),
    }


def snapshot(
    fx: Fixes,
    is_kev: Callable[[Any], bool],
    at: datetime,
    tracker_age: float | None,
    labels: ImageLabels | None = None,
    slim: Slimming | None = None,
) -> dict[str, Any]:
    """The file's content (see the module docstring)."""
    bucket_of = {id(r): name for name, rows in fx.waiting.items() for r in rows}
    grouped: dict[tuple[str, str, str], list[Any]] = {}
    for r in fx.urgent_without_fix(is_kev):
        grouped.setdefault((r.vuln_id, r.component, r.version), []).append(r)
    without = []
    for (vuln, component, version), rows in grouped.items():
        tiers = [r.tier for r in rows if r.tier]
        places: dict[str, set[str]] = {}
        for r in rows:
            places.setdefault(r.team, set()).add(
                f"{r.project}@{r.project_version}" if r.project_version else r.project
            )
        without.append(
            {
                "vuln_id": vuln,
                "component": component,
                "version": version,
                "tier": min(tiers) if tiers else 0,
                "kev": any(is_kev(r) for r in rows),
                "why": bucket_of.get(id(rows[0]), ""),
                "source": rows[0].source,
                "links": [list(link) for link in purllinks.dedupe(purllinks.purl_links(rows[0].purl))],
                "teams": {t: sorted(p) for t, p in sorted(places.items())},
            }
        )
    without.sort(key=lambda w: (not w["kev"], w["tier"] or 9, w["vuln_id"], w["component"]))
    waiting: dict[str, dict[str, int]] = {}
    for name, rows in fx.waiting.items():
        per: dict[str, int] = {}
        for r in rows:
            per[r.team] = per.get(r.team, 0) + 1
        waiting[name] = dict(sorted(per.items()))
    return {
        "format": FORMAT,
        "at": at.astimezone(UTC).isoformat(timespec="seconds"),
        "tracker_age_days": None if tracker_age is None else round(tracker_age, 2),
        "fixes": [_fix(g, labels) for g in fx.groups],
        "without_fix": without[:WITHOUT_FIX_MAX],
        "waiting": waiting,
        "slimming": _slimming(slim),
        "errors": fx.errors[:20],
    }


def _slimming(slim: Slimming | None) -> dict[str, Any]:
    if slim is None:
        return {"images": [], "counts": {}}
    return {
        "images": [i.to_json() for i in slim.images],
        "counts": {
            t: {k: n.get(k, 0) for k in ("judged", "unjudged", "sampling")}
            for t, n in sorted(slim.by_team.items())
        },
    }


def write(path: Path, doc: dict[str, Any]) -> None:
    """In place: the bind mounts pin the inode, so truncate and write the same file."""
    data = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    with path.open("r+" if path.exists() else "w", encoding="utf-8") as f:
        f.seek(0)
        f.write(data)
        f.truncate()


def read(path: Path, sleep: Callable[[float], None] = time.sleep) -> tuple[dict[str, Any] | None, str]:
    """(content, "") or (None, why): not written yet, being written, unreadable."""
    for i in range(READ_TRIES):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as e:
            return None, f"cannot read {path.name}: {e.strerror}"
        if not text.strip():
            return None, "no dt2dojo round has written the fixes yet"
        try:
            doc = json.loads(text)
        except ValueError:
            if i + 1 < READ_TRIES:
                sleep(0.2)  # caught mid-write: the round rewrites it in place
                continue
            return None, "the fixes file is being written; reload in a moment"
        if not isinstance(doc, dict) or doc.get("format") != FORMAT:
            return None, "the fixes file has an unknown format (an older or newer vulnflow?)"
        return doc, ""
    return None, "the fixes file is being written; reload in a moment"


def update(
    inv: Any,
    dt: Any,
    data_dir: Path,
    machines: Any,
    ranker: Any,
    tracker: Any,
    now: datetime | None = None,
) -> tuple[bool, list[str]]:
    """One round's step: build the fixes and write data/fixes.json. Returns (written,
    errors); with an incomplete findings list the file is left as it was."""
    from .compliance import client_projects, is_hidden
    from .fixes import FixLookup, group_fixes
    from .holdback import FILE as HELD_FILE
    from .holdback import HeldRecord, slimming
    from .report import collect_findings

    errors: list[str] = []
    kev = ranker.kev
    current = collect_findings(inv, dt, errors, kev, ranker.vectors, machines)
    if errors:
        return False, [f"findings incomplete, not updated: {errors[0]}"]
    clients = client_projects(machines)
    held = HeldRecord.load(data_dir / HELD_FILE)  # what this round held back (#225)
    rows = [
        f
        for f in current.values()
        if not is_hidden(f.project, f.tier, f.kev or f.vuln_id.upper() in kev, clients)
        and not held.reason(f.component_uuid, f.vuln_id, f.kev or f.vuln_id.upper() in kev)
    ]

    def is_kev(r: Any) -> bool:
        return bool(getattr(r, "kev", False)) or str(r.vuln_id).upper() in kev

    fx = group_fixes(rows, FixLookup(dt, tracker, records=ranker.vectors), is_kev)
    if ranker.vectors is not None:
        ranker.vectors.save()  # the records read for the fixes, for the next round
    age = getattr(tracker, "age_days", None)
    label_errors: list[str] = []
    at = now or datetime.now(UTC)
    slim = slimming(held.images, at.date())  # remove from image (#225)
    doc = snapshot(fx, is_kev, at, age, image_labels(dt, label_errors), slim)
    if label_errors:  # links are a convenience: say so once, keep the round going
        doc["errors"] = [
            *doc["errors"],
            f"{len(label_errors)} image label lookup(s) failed: {label_errors[0]}",
        ][:20]
    write(data_dir / FILE, doc)
    return True, [*fx.errors, *label_errors[:1]][:5]
