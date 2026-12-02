"""Go advisories whose versions the Go vulnerability database couldn't map (#210).

Some `GO-*` reports cover products whose releases aren't Go module versions, such as
`github.com/grafana/grafana` (no `/v13` module path). The Go database then says so in the
report ("The source advisory for this report contains additional versions that could not
be automatically mapped to standard Go module versions."), and its ranges are left open:
Dependency-Track's OSV record of GO-2026-6545 has "introduced 0" and "introduced
2.0.0-beta1+incompatible" with no fix, so every Grafana version matches. Seen live on
2026-12-02: 41 findings on grafana 13.3.2, four of them P2 on old CVEs' EPSS, all false.

The aliased GitHub advisory, which DT mirrors as source GITHUB, carries the product's real
ranges (">= 13.0.0, < 13.0.2"), or commit pseudo-versions ("< 1.9.2-0.20260616…") that sort
below any real release. So, offline, from DT only:

- the installed version in one of the GitHub ranges of the same package: affected, keep;
- outside all of them: say why ("GitHub GHSA-x ranges don't include 13.3.2");
- no GitHub record or no range for the package: say that;
- a version or bound that can't be compared: affected (never hide a finding on a guess).

Ranking caps such findings at P4 with the reason; `disputed` lists them as UNMAPPED-GO.
Nothing is suppressed.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from .patches import purl_base
from .versions import version_key

NOTE = "could not be automatically mapped to standard Go module versions"
MARKER = "UNMAPPED-GO"

# compact ranges, as VectorCache stores them: [identity, start incl, start excl, end incl,
# end excl] (strings, "" for none)
Range = list[str]


def is_unmapped(vuln: dict[str, Any]) -> bool:
    """An OSV `GO-*` record with the Go database's "could not be mapped" note."""
    return str(vuln.get("vulnId") or "").startswith("GO-") and NOTE in " ".join(
        str(vuln.get("description") or "").split()
    )


def compact_ranges(rec: dict[str, Any]) -> list[Range]:
    """The PURL ranges of a DT vulnerability record (affectedComponents)."""
    out: list[Range] = []
    for ac in rec.get("affectedComponents") or []:
        if not isinstance(ac, dict) or ac.get("identityType") != "PURL":
            continue
        out.append(
            [
                purl_base(str(ac.get("identity") or "")),
                *(
                    str(ac.get(k) or "")
                    for k in (
                        "versionStartIncluding",
                        "versionStartExcluding",
                        "versionEndIncluding",
                        "versionEndExcluding",
                    )
                ),
            ]
        )
    return out


def _in_range(version: str, r: Range) -> bool | None:
    """True/False, or None when a bound or the version can't be ordered."""
    cur = version_key(version)
    if cur is None:
        return None
    _, si, se, ei, ee = r
    for bound, ok in (
        (si, lambda k: cur >= k),
        (se, lambda k: cur > k),
        (ei, lambda k: cur <= k),
        (ee, lambda k: cur < k),
    ):
        if not bound:
            continue
        key = version_key(bound)
        if key is None:
            return None
        if not ok(key):
            return False
    return True


def unmapped_reason(
    purl: str,
    version: str,
    ids: Iterable[str],
    ranges_of: Callable[[str], list[Range] | None],
) -> str:
    """Why an unmapped Go advisory doesn't apply to this version, or "" when it may.
    ids: the finding's id and aliases; ranges_of(ghsa_id): the GitHub record's ranges, or
    None when DT has no such record."""
    base = purl_base(purl)
    checked: list[str] = []
    for ghsa in sorted(i for i in ids if i.startswith("GHSA-")):
        ranges = ranges_of(ghsa)
        mine = [r for r in ranges or [] if r[0] == base]
        if not mine:
            continue
        for r in mine:
            hit = _in_range(version, r)
            if hit is None or hit:
                return ""  # in a real range, or can't tell: keep it
        checked.append(ghsa)
    if checked:
        return (
            f"Go advisory with unmapped versions; GitHub {', '.join(checked)} "
            f"ranges don't include {version}"
        )
    return "Go advisory with unmapped versions; no GitHub ranges to check"
