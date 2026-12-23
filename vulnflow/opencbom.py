"""Crypto in the language packages of the SBOMs, from opencbom's open data (#226).

opencbom.com scans published npm, PyPI, Maven, Go, crates.io and NuGet packages and
publishes what it found as one gzip-compressed JSON Lines file per registry (CC BY 4.0,
"attribution: opencbom.com"; checked 2026-12-23):

    https://opencbom.com/bulk/latest/manifest.json        (sha256 of each file)
    https://opencbom.com/bulk/latest/<ecosystem>.jsonl.gz (2-10 MB, rebuilt every night)

Only data is taken from there: none of opencbom's code is installed or run, and its
per-package lookups (the API, `npx opencbom`) are never used, since they would tell the site
which packages we have. The files for the ecosystems in the SBOMs are downloaded whole, at
most once a week, and matched here against the component lists `pqc.readiness` already read.
Off unless VULNFLOW_OPENCBOM=1.

The files are untrusted input: size limits on the download, the unpacked data and each line,
the sha256 from the manifest (which guards against a broken download, not against the site),
and only package names, versions and algorithm names of a plain form are kept, in a small
index per ecosystem under data/opencbom/. When a download fails the last index is used and
the output says so; it never fails a round.

What a row means: the package's published source refers to the algorithm. It does not say
that our code calls it, and a package without a row may still use crypto (their scanner can
miss it). So it is a hint of where to look, never a finding. A version that wasn't scanned
is compared with the nearest scanned one, and the row names that version. Kept: algorithms
`pqc.algorithm_class` calls quantum-vulnerable or post-quantum, without the ones opencbom
itself leaves out of its counts (`opencbom:left-out`: guesses, tests, examples, docs).

The list has one row per package and team, all its versions together. First the packages
with nothing post-quantum in any version in use (they need a replacement or an upstream
change), then those that have it (an upgrade or a setting may be enough; `without_pq` names
the versions that lack it). Within both: most exposed first, then the most projects. The
exposure is machines.toml's by the rules of context.py, so a container has the one of its
`[hosts.<h>.images]` entry and never its host's.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import time
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from .clients import DependencyTrack, project_label
from .config import Inventory, Machines
from .context import context_for
from .net import Http
from .pqc import algorithm_class, exposure_rank, parse_version

BASE_URL = "https://opencbom.com/bulk/latest"
SITE = "https://opencbom.com"
ATTRIBUTION = "opencbom.com, CC BY 4.0"
DIR = "opencbom"  # under data/
INDEX_FORMAT = 1  # bump when the index or what goes into it changes; old ones are rebuilt
MAX_AGE = 7 * 86400.0
MAX_GZ_BYTES = 64 * 1024 * 1024  # the largest is 10 MB
MAX_BYTES = 1024 * 1024 * 1024  # unpacked; the largest is 217 MB
MAX_LINE = 16 * 1024 * 1024  # the longest is 2.3 MB
ECOSYSTEMS = {  # purl type -> file name
    "npm": "npm",
    "pypi": "pypi",
    "maven": "maven",
    "golang": "go",
    "cargo": "cargo",
    "nuget": "nuget",
}
SCANNED = ("ok", "empty")  # not `error` or `skipped`: those say nothing about the package
_ALGORITHM = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+/-]{0,63}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
NAMES_SHOWN = 8  # algorithms per package in the lists
VERSIONS_SHOWN = 3
TEXT_ROWS = 20  # packages per team in `vulnflow pqc` without --all
FORMAT = 2  # of Dependencies.to_json; pqcfile rewrites a file that has another one


def package_key(purl: str) -> tuple[str, str, str] | None:
    """(ecosystem, normalised name, version) of a language package's purl, else None."""
    body = purl.split("#", 1)[0].split("?", 1)[0]
    if not body.startswith("pkg:"):
        return None
    kind, sep, rest = body[4:].partition("/")
    eco = ECOSYSTEMS.get(kind.lower())
    if not sep or eco is None:
        return None
    name, at, version = rest.rpartition("@")
    if not at or not name:
        return None  # no version: nothing to compare
    name, version = unquote(name), unquote(version)
    if eco == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    elif eco in ("nuget", "go", "npm"):
        name = name.lower()
    if eco == "go":
        version = version.removeprefix("v")
    return (eco, name, version) if name and version else None


# ---- the bulk files -> an index per ecosystem ---------------------------------------------


def _lines(gz_body: bytes) -> Iterator[bytes]:
    total = 0
    with gzip.GzipFile(fileobj=io.BytesIO(gz_body)) as gz:
        while line := gz.readline(MAX_LINE + 1):
            total += len(line)
            if len(line) > MAX_LINE or total > MAX_BYTES:
                raise ValueError("larger than expected once unpacked")
            yield line


def _algorithms(record: dict[str, Any]) -> list[str]:
    """The quantum-vulnerable and post-quantum algorithms of one scanned release."""
    out = set()
    for c in record.get("components") or []:
        name = str(c.get("name") or "")
        if (c.get("cryptoProperties") or {}).get("assetType") != "algorithm":
            continue
        if any(p.get("name") == "opencbom:left-out" for p in c.get("properties") or []):
            continue
        if _ALGORITHM.fullmatch(name) and algorithm_class(name) != "other":
            out.add(name)
    return sorted(out)


def build_index(gz_body: bytes, eco: str) -> dict[str, dict[str, list[str]]]:
    """{package: {scanned version: [algorithms]}} of one bulk file. Releases without
    algorithms are kept (empty list): they are covered, and nothing was found."""
    out: dict[str, dict[str, list[str]]] = {}
    for line in _lines(gz_body):
        r = json.loads(line)
        if r.get("status") not in SCANNED:
            continue
        key = package_key(str(r.get("purl") or ""))
        if key and key[0] == eco:
            out.setdefault(key[1], {})[key[2]] = _algorithms(r)
    if not out:
        raise ValueError("no scanned packages in the file")
    return out


@dataclass
class Registry:
    """The indexes of the ecosystems asked for; `problem` says why one is old or missing."""

    packages: dict[str, dict[str, dict[str, list[str]]]] = field(default_factory=dict)
    as_of: str = ""  # the oldest file's date, from the manifest
    problem: str = ""

    def lookup(self, eco: str, name: str, version: str) -> tuple[str, list[str]] | None:
        """(the scanned version, its algorithms), or None for a package not in the data."""
        versions = self.packages.get(eco, {}).get(name)
        if not versions:
            return None
        best = version if version in versions else nearest(version, versions)
        return best, versions[best]


def nearest(version: str, scanned: Iterable[str]) -> str:
    """The newest scanned version up to ours, else the oldest after it."""
    ranked = sorted((parse_version(v) or (), v) for v in scanned)
    ours = parse_version(version)
    before = [v for p, v in ranked if ours is None or p <= ours]
    return before[-1] if before else ranked[0][1]


def _cached(path: Path) -> dict[str, Any] | None:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    ok = isinstance(doc, dict) and doc.get("format") == INDEX_FORMAT
    return doc if ok and isinstance(doc.get("packages"), dict) else None


def _save(path: Path, doc: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(doc, separators=(",", ":")), encoding="utf-8")
    os.replace(tmp, path)


def _manifest(http: Http) -> tuple[str, dict[str, str]]:
    """(date, {ecosystem: sha256})."""
    doc = http.get("manifest.json").json()
    sums = {
        str(f.get("ecosystem")): str(f.get("sha256"))
        for f in doc.get("files") or []
        if _SHA256.fullmatch(str(f.get("sha256")))
    }
    at = str(doc.get("generatedAt") or "")[:10]
    return (at if re.fullmatch(r"\d{4}-\d\d-\d\d", at) else ""), sums


def load(data_dir: Path, ecosystems: Iterable[str], http: Http | None = None,
         now: float | None = None) -> Registry:  # fmt: skip
    """The registry for these ecosystems: the cached indexes when younger than a week, else
    new downloads; when that fails, the old index with the problem named."""
    now = time.time() if now is None else now
    http = http or Http(BASE_URL, timeout=120.0, max_bytes=MAX_GZ_BYTES)
    reg = Registry()
    manifest: tuple[str, dict[str, str]] | None = None
    dates, problems = [], []
    for eco in sorted(set(ecosystems)):
        path = data_dir / DIR / f"{eco}.json"
        doc = _cached(path)
        age = now - float(doc.get("checked_at") or 0) if doc else None
        if age is None or not 0 <= age < MAX_AGE:
            try:
                if manifest is None:
                    manifest = _manifest(http)
                date, sums = manifest
                if eco not in sums:
                    raise ValueError("not in the manifest")
                if doc is None or doc.get("sha256") != sums[eco]:
                    body = http.get(f"{eco}.jsonl.gz").body
                    if hashlib.sha256(body).hexdigest() != sums[eco]:
                        raise ValueError("sha256 differs from the manifest's")
                    doc = {"packages": build_index(body, eco)}
                doc |= {"format": INDEX_FORMAT, "sha256": sums[eco], "date": date, "checked_at": now}
                _save(path, doc)
            except Exception as e:  # an outside site: whatever it sends, the round goes on
                problems.append(f"{eco}: {' '.join(str(e).split())[:160] or type(e).__name__}")
        if doc:
            reg.packages[eco] = doc["packages"]
            dates.append(str(doc.get("date") or ""))
    reg.as_of = min(dates, default="")
    if problems:
        reg.problem = "could not update " + "; ".join(problems)
    return reg


# ---- matched against the SBOMs ------------------------------------------------------------


@dataclass
class Package:
    """A package of a team whose source refers to public-key crypto, all versions in use."""

    team: str
    package: str  # "pypi/authlib"
    # (version in use, version opencbom scanned: another one when ours wasn't), newest first
    versions: list[tuple[str, str]]
    vulnerable: list[str]  # in any of the versions
    pq: list[str]  # in any of the versions
    without_pq: list[str]  # with `pq`: the versions in use that have none of it
    projects: list[tuple[str, str]]  # (name, version)
    exposure: str = ""  # the most exposed project's

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Dependencies:
    packages: list[Package] = field(default_factory=list)
    # team -> [language packages in its projects, of them scanned, of them this very version]
    coverage: dict[str, list[int]] = field(default_factory=dict)
    as_of: str = ""
    problem: str = ""

    def to_json(self) -> dict[str, Any]:
        return {"format": FORMAT, **asdict(self), "source": ATTRIBUTION}


def dependency_crypto(
    inv: Inventory,
    dt: DependencyTrack,
    data_dir: Path,
    machines: Machines,
    team: str | None = None,
    cache: dict[str, list[dict[str, Any]]] | None = None,
    http: Http | None = None,
    now: float | None = None,
) -> tuple[Dependencies, list[str]]:
    """The teams' language packages with public-key crypto in their source, in the order
    above, from the component lists `pqc.readiness` read. Errors are Dependency-Track's;
    opencbom's go to `problem`."""
    used: dict[tuple[str, tuple[str, str, str]], set[tuple[str, str]]] = {}
    exposures: dict[tuple[str, str], str] = {}
    errors: list[str] = []
    cache = {} if cache is None else cache
    for key, t in sorted(inv.teams.items()):
        if team and key != team:
            continue
        try:
            projects = [p for p in dt.projects_by_tag(t.dtrack_tag) if p.active]
        except Exception as e:
            errors.append(f"list DT projects for '{t.dtrack_tag}': {e}")
            continue
        for p in projects:
            try:
                if p.uuid not in cache:
                    cache[p.uuid] = dt.components(p.uuid)
            except Exception as e:
                errors.append(f"components of {p.name}: {e}")
                continue
            ctx = context_for(machines, p)
            exposures[p.name, p.version] = ctx.exposure if ctx else ""
            for c in cache[p.uuid]:
                pkg = package_key(str(c.get("purl") or ""))
                if pkg:
                    used.setdefault((key, pkg), set()).add((p.name, p.version))
    out = Dependencies()
    if errors or not used:
        return out, errors
    reg = load(data_dir, {pkg[0] for _, pkg in used}, http, now)
    out.as_of, out.problem = reg.as_of, reg.problem
    found: dict[tuple[str, str], list[tuple[str, str, list[str], set[tuple[str, str]]]]] = {}
    for (key, (eco, name, version)), where in used.items():
        n = out.coverage.setdefault(key, [0, 0, 0])
        n[0] += 1
        hit = reg.lookup(eco, name, version)
        if hit is None:
            continue
        scanned, algorithms = hit
        n[1] += 1
        n[2] += scanned == version
        if algorithms:
            found.setdefault((key, f"{eco}/{name}"), []).append((version, scanned, algorithms, where))
    for (key, package), uses in found.items():
        uses.sort(key=lambda u: (parse_version(u[0]) or (), u[0]), reverse=True)
        every = sorted({a for u in uses for a in u[2]})
        pq = [a for a in every if algorithm_class(a) == "pq"]
        places = sorted({p for u in uses for p in u[3]})
        out.packages.append(
            Package(
                key,
                package,
                versions=[(u[0], u[1]) for u in uses],
                vulnerable=[a for a in every if algorithm_class(a) == "vulnerable"],
                pq=pq,
                without_pq=[u[0] for u in uses if not set(u[2]) & set(pq)] if pq else [],
                projects=places,
                # a known exposure before an unknown one of the same rank
                exposure=min((exposures[p] for p in places), key=lambda e: (exposure_rank(e), not e)),
            )
        )
    out.packages.sort(
        key=lambda d: (bool(d.pq), exposure_rank(d.exposure), -len(d.projects), d.package, d.team)
    )
    return out, errors


def short(names: list[str]) -> str:
    """The algorithms for a list: without the sizes of one already named (RSA-2048 beside
    RSA), at most NAMES_SHOWN."""
    keep = [n for n in names if not any(n.startswith(f"{o}-") for o in names)]
    more = f" +{len(keep) - NAMES_SHOWN}" if len(keep) > NAMES_SHOWN else ""
    return ", ".join(keep[:NAMES_SHOWN]) + more


def versions_label(versions: Iterable[Iterable[str]]) -> str:
    """ "1.19.0, 1.18.0 (scanned: 1.17.2) +2"."""
    names = [v if v == s else f"{v} (scanned: {s})" for v, s in versions]
    more = f" +{len(names) - VERSIONS_SHOWN}" if len(names) > VERSIONS_SHOWN else ""
    return ", ".join(names[:VERSIONS_SHOWN]) + more


def pq_label(pq: list[str], without: list[str]) -> str:
    """The post-quantum algorithms, and which versions in use don't have them."""
    if not pq or not without:
        return short(pq)
    more = f" +{len(without) - VERSIONS_SHOWN}" if len(without) > VERSIONS_SHOWN else ""
    return f"{short(pq)} (not in {', '.join(without[:VERSIONS_SHOWN])}{more})"


def counts_line(packages: list[Package]) -> str:
    pq = sum(1 for d in packages if d.pq)
    return (
        f"{len(packages)} packages with public-key crypto: {len(packages) - pq} with nothing "
        f"post-quantum, {pq} with it"
    )


def coverage_line(name: str, n: list[int]) -> str:
    return f"{name}: {n[1]} of {n[0]} language packages are in the data, {n[2]} in this very version"


def text_lines(deps: Dependencies, everything: bool = False) -> list[str]:
    """`vulnflow pqc`'s dependency part: per team the first TEXT_ROWS packages, or all."""
    out = [
        f"Crypto in dependencies ({ATTRIBUTION}; data of {deps.as_of or '?'}). A hint: the "
        "package's source refers to it, not that your code uses it:"
    ]
    if deps.problem:
        out.append(f"  opencbom: {deps.problem}")
    for team, n in sorted(deps.coverage.items()):
        mine = [d for d in deps.packages if d.team == team]
        out += ["", f"  {coverage_line(team, n)}", f"  {counts_line(mine)}"]
        shown = mine if everything else mine[:TEXT_ROWS]
        for d in shown:
            exposure = f"  [{d.exposure}]" if d.exposure else ""
            out.append(f"  {d.package} {versions_label(d.versions)}{exposure}")
            for label, text in (
                ("quantum-vulnerable", short(d.vulnerable)),
                ("post-quantum", pq_label(d.pq, d.without_pq)),
            ):
                if text:
                    out.append(f"    {label:<19} {text}")
            first = ", ".join(project_label(p, v) for p, v in d.projects[:3])
            more = f" +{len(d.projects) - 3}" if len(d.projects) > 3 else ""
            out.append(f"    {'in':<19} {first}{more}")
        if len(mine) > len(shown):
            out.append(f"  ... and {len(mine) - len(shown)} more; --all lists them")
    if not deps.coverage:
        out.append("  no language packages in the SBOMs")
    return out
