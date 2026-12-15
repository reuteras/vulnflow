"""Post-quantum readiness of the crypto libraries in the SBOMs (`vulnflow pqc`, #226 step 1).

Dependency-Track already has every host's and image's packages, so this needs no new
collection: per active project, the oldest copy of each crypto library below, and whether
that version offers a post-quantum (hybrid) key exchange by default. It says what a host or
image *can* do, not what it is configured to use or which certificates it holds (that is
step 2 of #226: host crypto facts from the agent).

Only versions from the SBOMs are used. Nothing is looked up per product or project: the
rules are the table below, written by hand from each project's release notes (checked
2026-12-15 against the URLs in `source`).

A component is a library's copy when its package name (or, for Debian and Alpine, the
`upstream=` source in its purl) is one of the library's names and its purl type is an OS
package or `generic` (Homebrew and syft's binary matches). Language bindings that share a
name (`pkg:cargo/openssl`, `pkg:pypi/pyopenssl`) are not the library and are skipped. Go
counts each binary's `stdlib` (`pkg:golang/stdlib`): the TLS stack is compiled into the
binary, so the Go that built it is what matters, not a toolchain package on the host.

DT endpoints: GET /api/v1/project/tag/{tag}, GET /api/v1/component/project/{uuid} (both
VIEW_PORTFOLIO, seen live on 5.2.2), so the glue's read-only key is enough.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import parse_qs, unquote

from .clients import DependencyTrack, project_label
from .config import Inventory

OS_PURLS = ("pkg:deb/", "pkg:apk/", "pkg:rpm/", "pkg:alpm/", "pkg:generic/")


@dataclass(frozen=True)
class Library:
    key: str
    label: str
    names: frozenset[str]  # package names, or the source package (purl `upstream=`)
    pq_from: tuple[int, ...]  # first version with a PQ hybrid key exchange by default
    brings: str
    source: str  # release notes the rule was checked against


LIBRARIES: tuple[Library, ...] = (
    Library(
        "openssl",
        "OpenSSL",
        frozenset(
            {
                "openssl",  # Debian/Alpine/RPM tools, syft's binary match, upstream= of libssl*
                "openssl-libs",  # RPM
                "libssl3",
                "libssl3t64",
                "libcrypto3",  # Alpine
                "libssl1.1",
                "libcrypto1.1",
                "libssl1.0.0",
                "libssl1.0.2",
                "openssl@3",  # Homebrew
                "openssl@1.1",
            }
        ),
        (3, 5),
        "ML-KEM, ML-DSA, SLH-DSA; TLS offers X25519MLKEM768 and X25519 by default",
        "https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md",
    ),
    Library(
        "openssh",
        "OpenSSH",
        frozenset(
            {
                "openssh",
                "openssh-server",
                "openssh-client",
                "openssh-clients",  # RPM
                "openssh-sftp-server",
                "openssh-client-default",  # Alpine
                "openssh-server-pam",
            }
        ),
        (9, 0),
        "sntrup761x25519-sha512 by default from 9.0, mlkem768x25519-sha256 from 9.9 (the default "
        "from 10.0; 10.1 warns about a non-PQ key exchange)",
        "https://www.openssh.com/releasenotes.html",
    ),
    Library(
        "go",
        "Go (stdlib in binaries)",
        frozenset({"stdlib"}),
        (1, 24),
        "crypto/mlkem; X25519MLKEM768 by default in crypto/tls (unless GODEBUG tlsmlkem=0)",
        "https://go.dev/doc/go1.24",
    ),
)
BY_KEY = {lib.key: lib for lib in LIBRARIES}

_EPOCH = re.compile(r"^\d+:")
_NUMERIC = re.compile(r"^(\d+(?:\.\d+)*)")


def parse_version(v: str) -> tuple[int, ...] | None:
    """The upstream release as numbers: `1:10.0p1-7` -> (10, 0), `3.0.17-1~deb12u2` ->
    (3, 0, 17), `go1.24.4` -> (1, 24, 4), `1.1.1w` -> (1, 1, 1); None if there is none."""
    v = _EPOCH.sub("", v.strip()).removeprefix("go").removeprefix("v")
    m = _NUMERIC.match(v)
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def at_least(v: tuple[int, ...], floor: tuple[int, ...]) -> bool:
    n = max(len(v), len(floor))
    return v + (0,) * (n - len(v)) >= floor + (0,) * (n - len(floor))


def _purl_names(purl: str, name: str) -> set[str]:
    """The component's name, the purl's package name and its `upstream=` source, lowercased."""
    path, _, query = purl.partition("?")
    names = {name.lower(), unquote(path.rsplit("/", 1)[-1].split("@", 1)[0]).lower()}
    upstream = (parse_qs(query).get("upstream") or [""])[0]
    if upstream:
        names.add(unquote(upstream).split("@", 1)[0].lower())
    return names - {""}


def library_of(component: dict[str, Any]) -> Library | None:
    """The crypto library this component is a copy of, or None."""
    purl = str(component.get("purl") or "")
    name = str(component.get("name") or "")
    if purl.startswith("pkg:golang/stdlib@") or (purl.startswith("pkg:golang/") and name == "stdlib"):
        return BY_KEY["go"]
    if not purl.startswith(OS_PURLS):
        return None
    names = _purl_names(purl, name)
    for lib in LIBRARIES:
        if lib.key != "go" and names & lib.names:
            return lib
    return None


@dataclass
class Seen:
    """The oldest copy of one library in one project."""

    team: str
    project: str
    project_version: str
    library: str  # Library.key
    version: str  # as the SBOM has it
    ready: bool | None  # None: the version can't be read
    copies: int  # components of this library in the project

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


def project_libraries(team: str, project: str, version: str, comps: list[dict[str, Any]]) -> list[Seen]:
    """One Seen per library in the project: the oldest readable version decides (one old
    binary or package is enough to need work); unreadable only if no version is readable."""
    found: dict[str, list[str]] = {}
    for c in comps:
        lib = library_of(c)
        if lib is not None:
            found.setdefault(lib.key, []).append(str(c.get("version") or ""))
    out = []
    for key, versions in sorted(found.items()):
        parsed = [(v, p) for v in versions if (p := parse_version(v)) is not None]
        if parsed:
            raw, oldest = min(parsed, key=lambda vp: vp[1] + (0,) * (8 - len(vp[1])))
            ready: bool | None = at_least(oldest, BY_KEY[key].pq_from)
        else:
            raw, ready = sorted(versions)[0], None
        out.append(Seen(team, project, version, key, raw, ready, len(versions)))
    return out


def readiness(
    inv: Inventory, dt: DependencyTrack, team: str | None = None
) -> tuple[list[Seen], list[str]]:
    """Seen rows for the teams' active projects. A project in two teams counts for both
    (its components are fetched once); failures go to the errors and the walk carries on."""
    rows: list[Seen] = []
    errors: list[str] = []
    cache: dict[str, list[dict[str, Any]]] = {}
    for key, t in sorted(inv.teams.items()):
        if team and key != team:
            continue
        try:
            projects = [p for p in dt.projects_by_tag(t.dtrack_tag) if p.active]
        except Exception as e:
            errors.append(f"list DT projects for '{t.dtrack_tag}': {e}")
            continue
        for p in projects:
            if p.uuid not in cache:
                try:
                    cache[p.uuid] = dt.components(p.uuid)
                except Exception as e:
                    errors.append(f"components of {p.name}: {e}")
                    continue
            rows += project_libraries(key, p.name, p.version, cache[p.uuid])
    rows.sort(key=lambda r: (r.team, r.library, r.ready is not False, r.project, r.project_version))
    return rows, errors


def summary(rows: list[Seen]) -> list[tuple[str, str, int, int, int]]:
    """(team, library key, projects ready, not ready, version unknown), sorted."""
    counts: dict[tuple[str, str], list[int]] = {}
    for r in rows:
        c = counts.setdefault((r.team, r.library), [0, 0, 0])
        c[0 if r.ready else 1 if r.ready is False else 2] += 1
    return [(t, lib, c[0], c[1], c[2]) for (t, lib), c in sorted(counts.items())]


def needs(lib: Library) -> str:
    return ".".join(str(x) for x in lib.pq_from)


def text_lines(rows: list[Seen], everything: bool = False) -> list[str]:
    """`vulnflow pqc` output: the rules, the counts per team and library, then the projects
    below the line (all projects with `everything`)."""
    out = ["Post-quantum key exchange by default from (release notes):"]
    for lib in LIBRARIES:
        out.append(f"  {lib.label} {needs(lib)}: {lib.brings}  <{lib.source}>")
    if not rows:
        return [*out, "", "No crypto library found in the teams' active projects."]
    out += ["", f"{'team':<16} {'library':<10} {'ready':>6} {'not yet':>8} {'unknown':>8}"]
    for team, key, ok, no, unknown in summary(rows):
        out.append(f"{team:<16} {key:<10} {ok:>6} {no:>8} {unknown:>8}")
    listed = rows if everything else [r for r in rows if r.ready is not True]
    if listed:
        out += ["", "Every project:" if everything else "Not yet (oldest copy in the project):"]
        for r in listed:
            state = {True: "ready", False: f"needs {needs(BY_KEY[r.library])}", None: "unknown"}[r.ready]
            name = project_label(r.project, r.project_version)
            copies = f" ({r.copies} copies)" if r.copies > 1 else ""
            out.append(f"  {r.team:<14} {name}  {r.library} {r.version}{copies}  {state}")
    return out
