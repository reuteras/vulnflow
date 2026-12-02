"""Patch compliance of clients: laptops and desktops (#213).

On a laptop the useful question is whether the OS and each app are up to date, not which
CVE each old version has. A client is a host with `client = true` in machines.toml
(default for kind macos). For each one the weekly report shows:

- the OS version (the host project's version, `macos-27.2.1`) against the newest release
  of the same major line in Apple's list of current versions; a line Apple no longer
  lists is "unsupported";
- what Homebrew says is out of date: the agent's `vulnflow-client-status` component
  (from the `outdated` flags of `brew info`, the host's local index; nothing is fetched
  per package);
- days since the last upload.

Apple's list is `https://gdmf.apple.com/v2/pmv` (85 KB, every current iOS/macOS/visionOS
version; `PublicAssetSets.macOS[].ProductVersion`), downloaded whole, so it says nothing
about what we run. Its certificate chains to "Apple Root CA", which Debian's trust store
lacks (tried on the server 2026-12-02: CERTIFICATE_VERIFY_FAILED), so the request trusts
only that root, committed as vulnflow/certs/apple-root-ca.pem and checked against
APPLE_ROOT_SHA256 before use (fingerprint compared 2026-12-02 between Apple's download
and the chain gdmf serves). The list is fetched at most once a day; when Apple can't be
reached the last copy is used (the report says how old it is).

Client findings stay in Dependency-Track (`where`, `kev-watch`, `finding-watch`), but the
default views (`priorities`, the TUI, the reports' Needs action and new findings) and
DefectDojo get them only when KEV-listed or P1 (`is_hidden`).
"""

from __future__ import annotations

import hashlib
import json
import ssl
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .brewfix import prop
from .clients import DependencyTrack, DTProject
from .config import Machines
from .machines import HOST_KINDS, project_name
from .ranking import Ranker

APPLE_URL = "https://gdmf.apple.com/v2/pmv"
APPLE_ROOT = Path(__file__).parent / "certs" / "apple-root-ca.pem"
APPLE_ROOT_SHA256 = "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024"
APPLE_FILE = "apple-os-versions.json"
APPLE_MAX_AGE = 86400.0  # look for a newer list once a day
APPLE_MAX_BYTES = 2 * 1024 * 1024
CLIENT_STATUS = "vulnflow-client-status"  # the agent's data component
OUTDATED = "vulnflow:client:brew-outdated"
OUTDATED_LIST = "vulnflow:client:brew-outdated-list"


def client_projects(machines: Machines | None) -> frozenset[str]:
    """DT project names of the clients' host projects."""
    if machines is None:
        return frozenset()
    return frozenset(project_name(m) for m in machines.hosts.values() if m.client)


def is_hidden(project: str, tier: int, kev: bool, clients: frozenset[str]) -> bool:
    """A client's finding that stays out of DefectDojo and the default views: everything
    but KEV-listed and P1 ones."""
    return project in clients and not kev and tier != 1


# ---- Apple's current OS versions -------------------------------------------------------


def apple_context(pem: Path = APPLE_ROOT) -> ssl.SSLContext:
    """A TLS context that trusts only Apple Root CA, after checking the committed file is
    the certificate it should be."""
    text = pem.read_text(encoding="ascii")
    der = ssl.PEM_cert_to_DER_cert(text)
    if hashlib.sha256(der).hexdigest() != APPLE_ROOT_SHA256:
        raise ValueError(f"{pem} is not Apple Root CA (fingerprint differs)")
    return ssl.create_default_context(cadata=text)


def _download(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "vulnflow"})  # noqa: S310 - fixed https
    with urllib.request.urlopen(req, timeout=30, context=apple_context()) as resp:  # noqa: S310
        data: bytes = resp.read(APPLE_MAX_BYTES + 1)
    if len(data) > APPLE_MAX_BYTES:
        raise ValueError(f"{url}: larger than {APPLE_MAX_BYTES} bytes")
    return data


def macos_versions(doc: dict[str, Any]) -> list[str]:
    sets = doc.get("PublicAssetSets") or {}
    return sorted({str(m["ProductVersion"]) for m in sets.get("macOS") or [] if m.get("ProductVersion")})


@dataclass
class AppleReleases:
    macos: list[str]
    fetched_at: float  # 0: never
    error: str = ""  # why the last attempt failed, if it did

    def age_days(self, now: float) -> float | None:
        return (now - self.fetched_at) / 86400 if self.fetched_at else None


def apple_releases(
    data_dir: Path, now: float | None = None, fetch: Callable[[str], bytes] | None = None
) -> AppleReleases:
    """Apple's current macOS versions: the cached list when younger than a day, else a new
    download; when that fails, the cached list of any age (with the error)."""
    now = time.time() if now is None else now
    path = data_dir / APPLE_FILE
    cached = AppleReleases([], 0.0)
    try:
        c = json.loads(path.read_text(encoding="utf-8"))
        cached = AppleReleases([str(v) for v in c.get("macos") or []], float(c.get("fetched_at") or 0))
    except (OSError, ValueError, TypeError):
        pass
    if cached.fetched_at and now - cached.fetched_at < APPLE_MAX_AGE:
        return cached
    try:
        doc = json.loads((fetch or _download)(APPLE_URL))
        versions = macos_versions(doc if isinstance(doc, dict) else {})
        if not versions:
            raise ValueError("no macOS versions in the list")
    except Exception as e:  # keep the old list: a laptop report must still go out
        cached.error = f"{APPLE_URL}: {e}"
        return cached
    data_dir.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"fetched_at": now, "macos": versions}), encoding="utf-8")
    tmp.replace(path)
    return AppleReleases(versions, now)


def _parts(v: str) -> tuple[int, ...] | None:
    try:
        return tuple(int(x) for x in v.split("."))
    except ValueError:
        return None


def _line(v: tuple[int, ...]) -> tuple[int, ...]:
    """A release line: 27 for 27.x; 10.15 for the 10.x releases."""
    return v[:2] if v and v[0] == 10 else v[:1]


def newest_in_line(installed: str, current: list[str]) -> str | None:
    """The newest current release in the installed version's line; None when Apple lists
    none for that line (no longer supported) or the version can't be read."""
    mine = _parts(installed)
    if mine is None:
        return None
    same = [p for p in (_parts(v) for v in current) if p is not None and _line(p) == _line(mine)]
    return ".".join(str(x) for x in max(same)) if same else None


# ---- per client -------------------------------------------------------------------------


@dataclass
class ClientStatus:
    host: str
    team: str
    os: str  # "macOS 27.2.1", "debian-13", "" when never uploaded
    os_state: str  # "current", "behind (27.2.2)", "unsupported line", "unknown"
    outdated: int | None  # Homebrew packages out of date; None: no status from the agent
    outdated_list: str
    last_push_days: float | None

    @property
    def compliant(self) -> bool:
        return self.os_state == "current" and not self.outdated


def os_state(version: str, apple: AppleReleases) -> tuple[str, str]:
    """(shown OS, state) from the host project's version (`macos-27.2.1`)."""
    if not version.startswith("macos-"):
        return version, "unknown"
    v = version.removeprefix("macos-")
    if not apple.macos:
        return f"macOS {v}", "unknown"
    newest = newest_in_line(v, apple.macos)
    if newest is None:
        return f"macOS {v}", "unsupported line"
    mine, top = _parts(v), _parts(newest)
    current = mine is not None and top is not None and mine >= top
    return f"macOS {v}", "current" if current else f"behind ({newest})"


def client_status(
    dt: DependencyTrack,
    machines: Machines,
    apple: AppleReleases,
    errors: list[str],
    now: float | None = None,
) -> list[ClientStatus]:
    """One line per client: its newest host project version (the OS), the agent's status
    component (two requests) and its last upload. Host projects are found by their
    `kind-*` tag, like `machines.last_pushes`."""
    now = time.time() if now is None else now
    clients = sorted((m for m in machines.hosts.values() if m.client), key=lambda m: m.name)
    if not clients:
        return []
    by_name: dict[str, DTProject] = {}  # host project name -> its newest active version
    for kind in sorted({HOST_KINDS.get(m.kind, "host") for m in clients}):
        try:
            projects = dt.projects_by_tag(f"kind-{kind}")
        except Exception as e:
            errors.append(f"projects tagged kind-{kind}: {e}")
            continue
        for p in projects:
            old = by_name.get(p.name)
            if p.active and (old is None or (p.last_bom_import or 0) > (old.last_bom_import or 0)):
                by_name[p.name] = p
    out = []
    for m in clients:
        found = by_name.get(project_name(m))
        if found is None:
            out.append(ClientStatus(m.name, m.team, "", "unknown", None, "", None))
            continue
        p = found
        shown, state = os_state(p.version, apple)
        outdated: int | None = None
        listing = ""
        try:
            status = next(iter(dt.components_named(p.uuid, CLIENT_STATUS)), None)
            if status is not None:
                props = dt.component_properties(str(status.get("uuid")))
                raw = prop(props, OUTDATED)
                outdated = int(raw) if raw.isdigit() else None
                listing = prop(props, OUTDATED_LIST)
        except Exception as e:
            errors.append(f"client status of {m.name}: {e}")
        days = (now - p.last_bom_import) / 86400 if p.last_bom_import else None
        out.append(ClientStatus(m.name, m.team, shown, state, outdated, listing, days))
    return out


# ---- DefectDojo -------------------------------------------------------------------------


def client_fpf(fpf: bytes, p: DTProject, ranker: Ranker, team: str) -> tuple[bytes, int]:
    """A client's FPF export with only its KEV-listed and P1 findings, and how many were
    left out. Every finding is ranked for `team`, so finding-watch still sees them all
    (dt2dojo then calls apply_tiers without a team, or they would be recorded twice). The
    re-import's close_old_findings closes in DefectDojo what is left out."""
    doc = json.loads(fpf) or {}
    findings = doc.get("findings") or []
    kept = []
    for f in findings:
        vid = str((f.get("vulnerability") or {}).get("vulnId", "")).upper()
        tier = ranker.rank(p, f, team).tier
        if vid in ranker.kev or tier == 1:
            kept.append(f)
    doc["findings"] = kept
    return json.dumps(doc).encode(), len(findings) - len(kept)
