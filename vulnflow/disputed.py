"""Open findings whose CVE record says it is disputed, rejected or unsupported.

Where the marker is (checked against NVD and a real Dependency-Track, 2026-11-24): NVD keeps
it in the record's `cveTags` (`disputed`, `unsupported-when-assigned`) and `vulnStatus`
(`Rejected`), and no longer at the start of the description. Dependency-Track's copy of the
record has neither field, so the tags come from NVD's yearly JSON 2.0 feeds:

    https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<year>.json.gz  (CVE-1999..2001 are in 2002)
    https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-<year>.meta     (sha256 of the JSON)

Only the feeds for the years of your CVE ids are downloaded; nothing else about you is sent.
Each feed is read one record at a time (a year is up to ~580 MB of JSON) and reduced to a
small index in data/nvd/, kept until the `.meta` sha256 changes (checked once a day).

The old description prefix is still recognised, for records that carry it:

    ** DISPUTED ** An issue was discovered in ...
    ** REJECT ** DO NOT USE THIS CANDIDATE NUMBER. ...

ANY-VERSION: NVD's configuration lists the finding's product (vendor:product of the
component's CPE) as vulnerable with version `*` and no version range, so every version ever
made matches; for a CVE older than `any_version_years` (2) that is almost always an NVD data
error (seen: cpe:2.3:a:apple:safari:* on 72 Safari CVEs from 2005-2012, matching Safari 27.2).
Recent ones are not flagged: "every version, no fix yet" can be true.
When the record also ties the product to old macOS versions ("safari:* AND running on
mac_os_x:10.5.8", CVE-2007-6166), which Dependency-Track's matching ignores, ranking caps the
finding at P4 on a Mac with a newer macOS, KEV or not (`old_macos_reason`).

UNMAPPED-GO: a Go advisory the Go database couldn't map to the product's releases (gomap.py,
e.g. Grafana), whose aliased GitHub advisory ranges in Dependency-Track don't include the
installed version, or that has none to check. Ranking caps these at P4.

A marker is a signal for review, not a verdict. Who disputes it varies (sometimes the
maintainer says "working as intended", sometimes a vendor disputes a researcher). The rows
use the same shape as `vulnflow debian --json`, so after review `vulnflow ignore` can apply
them; the `reason` field becomes the analysis comment.
"""

from __future__ import annotations

import codecs
import gzip
import hashlib
import io
import json
import logging
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from .clients import DependencyTrack
from .config import Inventory
from .duplicates import vulnerability_ids
from .gomap import MARKER as UNMAPPED_GO
from .gomap import compact_ranges, is_unmapped, unmapped_reason
from .net import Http, Transport
from .patches import cve_id, open_findings

log = logging.getLogger(__name__)

# The marker leads the description; anchoring avoids matching a CVE that merely mentions it.
MARKER = re.compile(r"\s*\*\*\s*(DISPUTED|REJECT(?:ED)?)\s*\*\*\s*(.*)", re.IGNORECASE | re.DOTALL)
SNIPPET = 160
FEED_URL = "https://nvd.nist.gov/feeds/json/cve/2.0"
# a year's .json.gz is ~26 MB (2024, 2025); the cap leaves room for growth
MAX_FEED_BYTES = 256 * 1024 * 1024
# NVD cveTags worth a review; `exclusively-hosted-service` cannot be in an SBOM
NVD_TAGS = {"disputed": "DISPUTED", "unsupported-when-assigned": "UNSUPPORTED"}
_CVE = re.compile(r"CVE-(\d{4})-\d+$")
_ORDER = {"REJECT": 0, "DISPUTED": 1, "UNSUPPORTED": 2, "ANY-VERSION": 3, "UNMAPPED-GO": 4}
INDEX_FORMAT = 3  # bump when the cached per-year index gains fields; old ones are rebuilt
# still read offline, where nothing can rebuild them (2: no macOS conditions)
OFFLINE_FORMATS = (2, INDEX_FORMAT)
MACOS_PRODUCTS = {"apple:mac_os_x", "apple:mac_os_x_server", "apple:macos", "apple:mac_os"}


@dataclass
class DisputedFinding:
    team: str
    project: str
    component: str
    version: str
    vuln_id: str
    severity: str
    marker: str
    reason: str
    project_uuid: str = ""
    component_uuid: str = ""
    vuln_uuid: str = ""
    project_version: str = ""


def disputed_marker(description: str) -> tuple[str, str] | None:
    """(DISPUTED|REJECT, text after the marker) if the description starts with one."""
    m = MARKER.match(description or "")
    if not m:
        return None
    return ("REJECT" if m.group(1).upper().startswith("REJECT") else "DISPUTED"), m.group(2).strip()


def record_flag(cve: dict[str, Any]) -> tuple[str, str] | None:
    """(REJECT|DISPUTED|UNSUPPORTED, explanation) for an NVD JSON 2.0 `cve` object."""
    desc = next(
        (str(d.get("value") or "") for d in cve.get("descriptions") or [] if d.get("lang") == "en"),
        "",
    )
    if str(cve.get("vulnStatus") or "") == "Rejected":
        return "REJECT", desc
    tags = {t for group in cve.get("cveTags") or [] for t in group.get("tags") or []}
    for tag, marker in NVD_TAGS.items():
        if tag in tags:
            # the dispute itself is usually a trailing "NOTE: ..." sentence
            note = desc.find("NOTE:")
            return marker, desc[note:] if note >= 0 else desc
    return disputed_marker(desc)


def unbounded_products(cve: dict[str, Any]) -> list[str]:
    """vendor:product of every vulnerable CPE match with version `*` and no version range."""
    out = set()
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                parts = str(m.get("criteria", "")).split(":")
                if (
                    m.get("vulnerable")
                    and len(parts) > 5
                    and parts[5] == "*"
                    and not any(k.startswith("version") for k in m)
                ):
                    out.add(f"{parts[3]}:{parts[4]}")
    return sorted(out)


def _macos_pins(node: dict[str, Any]) -> list[str]:
    """The macOS versions of a "running on" node: only operating systems that are not
    themselves vulnerable, at least one of them macOS and every macOS one an exact version;
    [] for any other node."""
    if node.get("negate") or node.get("operator") != "OR":
        return []
    pins = []
    for m in node.get("cpeMatch") or []:
        parts = str(m.get("criteria", "")).split(":")
        if m.get("vulnerable") or len(parts) <= 5 or parts[2] != "o":
            return []
        if f"{parts[3]}:{parts[4]}" in MACOS_PRODUCTS:
            if _version(parts[5]) is None:  # "*", "-": any version
                return []
            pins.append(parts[5])
    return pins


def macos_conditions(cve: dict[str, Any]) -> dict[str, list[str]]:
    """{vendor:product: [macOS versions]} for the unbounded products that every
    configuration listing them ties to exact macOS versions. One configuration without
    such a condition, or with a form not understood here, leaves the product out."""
    pins: dict[str, set[str]] = {}
    free: set[str] = set()
    for conf in cve.get("configurations") or []:
        nodes = conf.get("nodes") or []
        listed = {
            ":".join(str(m.get("criteria", "")).split(":")[3:5])
            for node in nodes
            for m in node.get("cpeMatch") or []
            if m.get("vulnerable")
        }
        found = {v for node in nodes for v in _macos_pins(node)}
        if found and conf.get("operator") == "AND" and not conf.get("negate"):
            for product in listed:
                pins.setdefault(product, set()).update(found)
        else:
            free |= listed
    return {
        p: sorted(pins[p], key=lambda v: _version(v) or ())
        for p in unbounded_products(cve)
        if p in pins and p not in free
    }


def _version(v: str) -> tuple[int, ...] | None:
    parts = v.split(".")
    return tuple(int(x) for x in parts) if all(x.isascii() and x.isdigit() for x in parts) else None


def scan_feed(
    gz_body: bytes, chunk: int = 1 << 20
) -> tuple[list[str], dict[str, list[str]], str, dict[str, list[Any]]]:
    """(every CVE id in the feed, {id: [marker, explanation]} for the flagged ones, sha256 of
    the uncompressed JSON, {id: [published, [vendor:product, ...]]} for the CVEs that list a
    product for every version, with macos_conditions as a third item when there are any).
    Reads one record at a time: json.load of a year needs gigabytes."""
    dec = json.JSONDecoder()
    text = codecs.getincrementaldecoder("utf-8")()
    digest = hashlib.sha256()
    ids: list[str] = []
    flags: dict[str, list[str]] = {}
    anyver: dict[str, list[Any]] = {}
    with gzip.GzipFile(fileobj=io.BytesIO(gz_body)) as gz:
        buf, pos, eof = "", 0, False

        def more() -> None:
            nonlocal buf, pos, eof
            data = gz.read(chunk)
            if data:
                digest.update(data)
                buf = buf[pos:] + text.decode(data)
            else:
                eof = True
                buf = buf[pos:] + text.decode(b"", final=True)
            pos = 0

        while True:  # find the start of the "vulnerabilities" array
            i = buf.find('"vulnerabilities"')
            j = buf.find("[", i) if i >= 0 else -1
            if j >= 0:
                pos = j + 1
                break
            if eof:
                raise ValueError("no 'vulnerabilities' array in the feed")
            more()
        while True:
            while pos < len(buf) and buf[pos] in " \t\r\n,":
                pos += 1
            if pos >= len(buf):
                if eof:
                    raise ValueError("feed ends inside the 'vulnerabilities' array")
                more()
                continue
            if buf[pos] == "]":
                break
            try:
                item, pos = dec.raw_decode(buf, pos)
            except json.JSONDecodeError:
                if eof:
                    raise
                more()  # the record runs past the buffer
                continue
            cve = (item or {}).get("cve") or {}
            cid = str(cve.get("id") or "")
            if cid:
                ids.append(cid)
                flag = record_flag(cve)
                if flag:
                    flags[cid] = [flag[0], flag[1][:600]]
                products = unbounded_products(cve)
                if products:
                    anyver[cid] = [str(cve.get("published") or "")[:10], products]
                    macos = macos_conditions(cve)
                    if macos:
                        anyver[cid].append(macos)
        while not eof:  # the rest only for the checksum
            more()
            buf, pos = "", 0
    return ids, flags, digest.hexdigest().upper(), anyver


def _meta_sha256(body: bytes) -> str:
    for line in body.decode("utf-8", "replace").splitlines():
        key, _, value = line.partition(":")
        if key.strip() == "sha256":
            return value.strip().upper()
    raise ValueError("no sha256 in the .meta file")


class NvdFeeds:
    """Disputed/rejected/unsupported flags from NVD's yearly feeds, cached per year."""

    def __init__(
        self,
        cache_dir: Path,
        transport: Transport | None = None,
        ttl_seconds: int = 24 * 3600,
        url: str = FEED_URL,
        notify: Callable[[str], None] | None = None,
        offline: bool = False,
    ):
        """offline: only the indexes already in data/nvd, whatever their age; never a
        download (finding-watch runs in every dt2dojo round and must not fetch a ~580 MB
        year feed; `disputed` keeps them current)."""
        self.dir = cache_dir / "nvd"
        self.offline = offline
        self.ttl = ttl_seconds
        self.http = Http(url, transport=transport, timeout=600, max_bytes=MAX_FEED_BYTES)
        self.notify = notify or (lambda msg: None)
        self._years: dict[int, _YearIndex | None] = {}
        self.errors: list[str] = []

    @staticmethod
    def feed_year(cve_id: str) -> int | None:
        m = _CVE.match(cve_id.upper())
        return max(int(m.group(1)), 2002) if m else None

    def _year(self, year: int) -> _YearIndex | None:
        if year in self._years:
            return self._years[year]
        index = self.dir / f"nvdcve-2.0-{year}.flags.json"
        cached: dict[str, Any] | None = None
        if index.is_file():
            try:
                cached = json.loads(index.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                cached = None
        current = bool(cached) and (cached or {}).get("format") == INDEX_FORMAT
        loaded: _YearIndex | None = None
        if self.offline:
            usable = cached if cached and cached.get("format") in OFFLINE_FORMATS else None
            self._years[year] = _YearIndex.of(usable) if usable else None
            return self._years[year]
        try:
            if current and cached and time.time() - index.stat().st_mtime < self.ttl:
                loaded = _YearIndex.of(cached)
            else:
                want = _meta_sha256(self.http.get(f"nvdcve-2.0-{year}.meta").body)
                if current and cached and cached.get("sha256") == want:
                    os.utime(index)  # unchanged upstream: fresh for another day
                else:
                    self.notify(f"downloading NVD feed {year}")
                    ids, flags, got, anyver = scan_feed(self.http.get(f"nvdcve-2.0-{year}.json.gz").body)
                    if got != want:
                        raise ValueError(f"sha256 {got} does not match the .meta file ({want})")
                    cached = {
                        "format": INDEX_FORMAT,
                        "sha256": got,
                        "ids": ids,
                        "flags": flags,
                        "anyver": anyver,
                    }
                    self.dir.mkdir(parents=True, exist_ok=True)
                    tmp = index.with_suffix(".tmp")
                    tmp.write_text(json.dumps(cached), encoding="utf-8")
                    tmp.replace(index)
                loaded = _YearIndex.of(cached)
        except Exception as e:
            self.errors.append(f"NVD feed {year}: {e}")
            if cached:  # stale beats nothing; the error says it is stale
                loaded = _YearIndex.of(cached)
        self._years[year] = loaded
        return loaded

    def knows(self, cve_id: str) -> bool:
        """False when NVD could not answer: not a CVE id, feed unavailable, or too new."""
        year = self.feed_year(cve_id)
        data = self._year(year) if year else None
        return data is not None and cve_id.upper() in data.ids

    def flag(self, cve_id: str) -> tuple[str, str] | None:
        """(marker, explanation) when NVD flags the CVE."""
        year = self.feed_year(cve_id)
        data = self._year(year) if year else None
        got = data.flags.get(cve_id.upper()) if data else None
        return (got[0], got[1]) if got else None

    def any_version(self, cve_id: str) -> tuple[str, set[str]] | None:
        """(published YYYY-MM-DD, {vendor:product}) when NVD lists products for every version."""
        year = self.feed_year(cve_id)
        data = self._year(year) if year else None
        got = data.anyver.get(cve_id.upper()) if data else None
        return (str(got[0]), set(got[1])) if got else None

    def macos_versions(self, cve_id: str, product: str) -> list[str]:
        """The only macOS versions NVD lists the product on (macos_conditions), or []."""
        year = self.feed_year(cve_id)
        data = self._year(year) if year else None
        got = data.anyver.get(cve_id.upper()) if data else None
        return list(got[2].get(product) or []) if got and len(got) > 2 else []


@dataclass
class _YearIndex:
    ids: set[str]
    flags: dict[str, list[str]]
    anyver: dict[str, list[Any]]

    @classmethod
    def of(cls, cached: dict[str, Any]) -> _YearIndex:
        return cls(set(cached["ids"]), cached["flags"], cached.get("anyver") or {})


def _reason(vuln_id: str, marker: str, text: str, where: str) -> str:
    snippet = " ".join(text.split())
    if len(snippet) > SNIPPET:
        snippet = snippet[: SNIPPET - 1].rstrip() + "…"
    return f"{vuln_id} is marked {marker} {where}" + (f': "{snippet}"' if snippet else "")


@dataclass
class DisputedResult:
    rows: list[DisputedFinding]
    checked: int  # open findings with a vulnerability id
    unchecked: int  # CVE findings the NVD feeds could not answer for (0 without feeds)
    errors: list[str]


def _cpe_product(cpe: str) -> str:
    parts = cpe.split(":")
    return f"{parts[3]}:{parts[4]}" if cpe.startswith("cpe:2.3:") and len(parts) > 5 else ""


def any_version_reason(nvd: NvdFeeds, vuln_id: str, cpe: str, version: str, cutoff: date) -> str | None:
    """Why NVD's data, not the component, makes this a finding: NVD lists the component's
    vendor:product as vulnerable in every version and the CVE was published before
    `cutoff`; None otherwise (or when NVD can't say)."""
    product = _cpe_product(cpe)
    av = nvd.any_version(vuln_id) if product and vuln_id.startswith("CVE-") else None
    if av and product in av[1] and av[0] and av[0] < cutoff.isoformat():
        return (
            f"NVD lists {product} as vulnerable in every version (no version range); "
            f"published {av[0]}, installed {version or '?'}"
        )
    return None


def old_macos_reason(
    nvd: NvdFeeds, vuln_id: str, cpe: str, version: str, host_version: str, cutoff: date
) -> str:
    """Why an ANY-VERSION finding can't apply to this Mac: NVD lists the product only on
    macOS versions of older release lines than the host's (`host_version`, the host
    project's version, `macos-27.2.1`). "" when it may apply or can't be told."""
    from .compliance import _line

    host = _version(host_version.removeprefix("macos-"))
    if not host_version.startswith("macos-") or host is None:
        return ""
    if any_version_reason(nvd, vuln_id, cpe, version, cutoff) is None:
        return ""
    product = _cpe_product(cpe)
    pins = nvd.macos_versions(vuln_id, product)
    if not pins or any(_line(_version(v) or host) >= _line(host) for v in pins):
        return ""
    span = pins[0] if len(pins) == 1 else f"{pins[0]}-{pins[-1]}"
    return (
        f"check: NVD data error: every {product} version listed, but only on macOS {span}; "
        f"this host runs {'.'.join(map(str, host))}"
    )


def disputed_findings(
    inv: Inventory,
    dt: DependencyTrack,
    team: str | None = None,
    nvd: NvdFeeds | None = None,
    *,
    any_version_years: float = 2,
    today: date | None = None,
) -> DisputedResult:
    """Open findings with a marker. Without `nvd` only the description prefix is checked,
    which current NVD records no longer carry. any_version_years 0 turns ANY-VERSION off."""
    cutoff = (today or date.today()) - timedelta(days=round(any_version_years * 365.25))
    rows: list[DisputedFinding] = []
    errors: list[str] = []
    checked = unchecked = 0
    records: dict[tuple[str, str], str] = {}  # description lookups for findings without one
    github: dict[str, list[list[str]] | None] = {}  # GHSA id -> its PURL ranges (gomap.py)

    def github_ranges(ghsa: str) -> list[list[str]] | None:
        if ghsa not in github:
            try:
                rec = dt.vulnerability("GITHUB", ghsa)
            except Exception as e:
                errors.append(f"GITHUB/{ghsa}: {e}")
                rec = None
            github[ghsa] = compact_ranges(rec) if rec is not None else None
        return github[ghsa]

    for key, proj, f in open_findings(inv, dt, team, errors):
        v: dict[str, Any] = f.get("vulnerability") or {}
        src, vid = str(v.get("source") or ""), str(v.get("vulnId") or "")
        if not vid:
            continue
        checked += 1
        hit: tuple[str, str] | None = None
        where = "in its CVE record"
        desc = str(v.get("description") or "")
        cve = cve_id(vid)  # DT's OSV source names Debian's records DEBIAN-CVE-...
        if nvd is not None and cve:
            if not nvd.knows(cve):
                unchecked += 1
            hit, where = nvd.flag(cve), "in NVD"
        if hit is None:
            if not desc and src:
                if (src, vid) not in records:
                    try:
                        rec = dt.vulnerability(src, vid) or {}
                        records[(src, vid)] = str(rec.get("description") or "")
                    except Exception as e:
                        errors.append(f"{src}/{vid}: {e}")
                        records[(src, vid)] = ""
                desc = records[(src, vid)]
            hit = disputed_marker(desc)
            where = "in its CVE record"
        c: dict[str, Any] = f.get("component") or {}
        if hit is None and nvd is not None and any_version_years > 0:
            why = any_version_reason(
                nvd, vid, str(c.get("cpe") or ""), str(c.get("version") or ""), cutoff
            )
            if why:
                where, hit = "in NVD", ("ANY-VERSION", why)
        if hit is None and src == "OSV" and is_unmapped({"vulnId": vid, "description": desc}):
            why = unmapped_reason(
                str(c.get("purl") or ""),
                str(c.get("version") or ""),
                vulnerability_ids(v),
                github_ranges,
            )
            if why:
                rows.append(
                    DisputedFinding(
                        team=key,
                        project=proj.name,
                        project_version=proj.version,
                        component=c.get("name", ""),
                        version=c.get("version", ""),
                        vuln_id=vid,
                        severity=v.get("severity", ""),
                        marker=UNMAPPED_GO,
                        reason=f"{vid}: {why}",
                        project_uuid=proj.uuid,
                        component_uuid=str(c.get("uuid") or ""),
                        vuln_uuid=str(v.get("uuid") or ""),
                    )
                )
            continue
        if hit is None:
            continue
        marker, text = hit
        rows.append(
            DisputedFinding(
                team=key,
                project=proj.name,
                project_version=proj.version,
                component=c.get("name", ""),
                version=c.get("version", ""),
                vuln_id=vid,
                severity=v.get("severity", ""),
                marker=marker,
                reason=_reason(vid, marker, text, where),
                project_uuid=proj.uuid,
                component_uuid=str(c.get("uuid") or ""),
                vuln_uuid=str(v.get("uuid") or ""),
            )
        )
    # withdrawn candidates first: they are the clearest cases
    rows.sort(key=lambda r: (_ORDER.get(r.marker, 9), r.team, r.project, r.component, r.vuln_id))
    if nvd is not None:
        errors.extend(nvd.errors)
    return DisputedResult(rows, checked, unchecked, errors)
