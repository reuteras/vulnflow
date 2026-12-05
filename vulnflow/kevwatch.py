"""New KEV entries -> chat, with what they hit in our estate (`vulnflow kev-watch`).

The catalog is CISA KEV, plus VulnCheck KEV when VULNCHECK_API_TOKEN is set (intel.py);
each entry is labelled with the catalog that lists it ("CISA KEV" when both do).

The receiver only hears about a KEV addition when OpenCVE reports a change for a product a
team follows. This watches the catalog itself: every run compares it with the CVE IDs seen
before (`kev-seen.json` in the data directory) and, for each new entry, looks for

- open Dependency-Track findings with that CVE (the team, project and component), and
- teams whose OpenCVE subscriptions name the vendor. KEV names vendors for people
  ("Palo Alto Networks"), NVD with slugs (`paloaltonetworks`); both are compared with
  everything but letters and digits removed. Vendor level only: KEV's product names
  don't map onto NVD's.

The team channel gets the entries that hit something, mentioning the teams; the SOC
channel (VULNFLOW_SOC_WEBHOOK) gets every new entry. The first run only records what is
in the catalog, so it doesn't post the whole list; the same goes for the first run with a
new source (adding a VulnCheck token would otherwise post its 4000+ extra entries). An
entry counts as seen once its messages were delivered, so a failed delivery is retried on
the next run. A CVE is seen once, whichever catalog listed it first: VulnCheck often lists
one before CISA, and CISA adding it later is not posted again.

Each catalog can also have a channel of its own (CATALOG_CHANNELS: `kev-cisa`, and
`kev-vulncheck` with a token): every new entry in that catalog, as the catalog lists it, with
the same matches as the SOC message. These keep their own record per catalog (`channels` in
the state file), so CISA adding a CVE that VulnCheck listed weeks ago is still posted in the
CISA channel; the first run of a channel only records; delivery is tracked per channel. Every
new entry is listed (matches first): VulnCheck adds about 13 a day, up to ~100 on a busy day
(measured over 60 days to 2026-11-29). A message longer than MAX_POST is sent as numbered
parts, split between entries (Mattermost refuses a post over 16383 characters by default).
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .config import Inventory
from .intel import CISA, VULNCHECK
from .textsafe import plain

log = logging.getLogger(__name__)
STATE_FILE = "kev-seen.json"
# catalog (kevSource) -> (.env key of its webhook, Mattermost channel mm-bootstrap creates)
CATALOG_CHANNELS = {
    CISA: ("VULNFLOW_KEV_WEBHOOK_CISA", "kev-cisa"),
    VULNCHECK: ("VULNFLOW_KEV_WEBHOOK_VULNCHECK", "kev-vulncheck"),
}
# under Mattermost's default MaxPostSize (16383 runes), with room for the part header
MAX_POST = 15000
LOG_FILE = "kev-new.jsonl"  # next to the state: one line per entry posted, for the reports

# (team, project label, component and version, CVE id) of one open finding
Finding = tuple[str, str, str, str]


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


@dataclass
class KevHit:
    cve: str
    vendor: str
    product: str
    name: str
    date_added: str
    ransomware: bool
    source: str = CISA  # the catalog that lists it: CISA or VulnCheck
    findings: dict[str, list[str]] = field(default_factory=dict)  # team -> "project: component"
    follows: list[str] = field(default_factory=list)  # teams following the vendor

    @property
    def matched(self) -> bool:
        return bool(self.findings or self.follows)

    def teams(self) -> list[str]:
        return sorted(set(self.findings) | set(self.follows))

    def where(self) -> str:
        found = [f"findings in {t}" for t in sorted(self.findings)]
        return ", ".join([*found, *(f"{t} follows" for t in self.follows)]) or "nothing of ours"


@dataclass
class WatchResult:
    baseline: int = 0  # first run (of a source): entries recorded, nothing posted
    baseline_sources: list[str] = field(default_factory=list)
    new: list[KevHit] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    channel_baseline: dict[str, int] = field(default_factory=dict)  # catalog -> recorded
    channel_new: dict[str, list[KevHit]] = field(default_factory=dict)  # catalog -> posted


def load_seen(path: Path) -> tuple[set[str], set[str]] | None:
    """(the CVE IDs seen before, the sources they came from), or None on the first run. A
    file written before VulnCheck support has no `sources`: it was CISA's."""
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    sources = {str(x) for x in data.get("sources", [CISA])}
    return {str(c).upper() for c in data.get("seen", [])}, sources


def load_channels(path: Path) -> dict[str, set[str]]:
    """catalog -> the CVE IDs its channel has been sent (or recorded on its first run)."""
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {str(k): {str(c).upper() for c in v} for k, v in (data.get("channels") or {}).items()}


def save_seen(
    path: Path, seen: set[str], sources: set[str], channels: dict[str, set[str]] | None = None
) -> None:
    """channels None keeps what the file has."""
    if channels is None:
        channels = load_channels(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    data: dict[str, Any] = {"seen": sorted(seen), "sources": sorted(sources)}
    if channels:
        data["channels"] = {k: sorted(v) for k, v in sorted(channels.items())}
    tmp.write_text(json.dumps(data) + "\n", encoding="utf-8")
    tmp.replace(path)


def _source(e: dict[str, Any]) -> str:
    return str(e.get("kevSource") or CISA)


def followers(inv: Inventory, vendor: str) -> list[str]:
    """Teams whose OpenCVE subscriptions (vendors, or products of a vendor) name it."""
    v = _norm(vendor)
    return sorted(
        key for key, t in inv.teams.items() if v and v in {_norm(x) for x in [*t.vendors, *t.products]}
    )


def match(inv: Inventory, entries: list[dict[str, Any]], findings: Iterable[Finding]) -> list[KevHit]:
    by_cve: dict[str, dict[str, list[str]]] = {}
    for team, project, component, cve in findings:
        by_cve.setdefault(cve.upper(), {}).setdefault(team, []).append(f"{project}: {component}")
    hits = []
    for e in entries:
        cve = str(e.get("cveID", "")).upper()
        vendor = str(e.get("vendorProject", ""))
        hits.append(
            KevHit(
                cve=cve,
                vendor=vendor,
                product=str(e.get("product", "")),
                name=str(e.get("vulnerabilityName", "")),
                date_added=str(e.get("dateAdded", "")),
                ransomware=str(e.get("knownRansomwareCampaignUse", "")).lower() == "known",
                source=_source(e),
                findings={t: sorted(set(v)) for t, v in by_cve.get(cve, {}).items()},
                follows=followers(inv, vendor),
            )
        )
    return hits


def _head(h: KevHit) -> str:
    extra = ", ransomware use" if h.ransomware else ""
    what = plain(f"{h.vendor} {h.product}: {h.name}")
    return f"{h.cve} {what} ({h.source} KEV, added {h.date_added}{extra})"


def format_team(hits: list[KevHit], inv: Inventory, opencve_url: str = "") -> str | None:
    """The team channel: new entries that hit an open finding or a followed vendor."""
    hot = [h for h in hits if h.matched]
    if not hot:
        return None
    mentions = sorted(
        {inv.teams[t].chat_mention for h in hot for t in h.teams() if t in inv.teams} - {""}
    )
    lines = [f"{' '.join(mentions) + ' ' if mentions else ''}New in KEV ({len(hot)}):"]
    for h in hot:
        link = f" {opencve_url.rstrip('/')}/cve/{h.cve}" if opencve_url else ""
        lines.append(f"- {_head(h)}{link}")
        for team, where in sorted(h.findings.items()):
            shown = "; ".join(where[:3]) + (f" (+{len(where) - 3} more)" if len(where) > 3 else "")
            lines.append(f"  open finding, team {team}: {shown}")
        if h.follows:
            lines.append(f"  vendor followed by: {', '.join(h.follows)}")
    return "\n".join(lines)


def format_catalog(source: str, hits: list[KevHit]) -> str | None:
    """A catalog's own channel: all its new entries, the ones that hit something first."""
    if not hits:
        return None
    ordered = [h for h in hits if h.matched] + [h for h in hits if not h.matched]
    lines = [f"New in {source} KEV ({len(hits)}):"]
    lines += [f"- {_head(h)} -> {h.where()}" for h in ordered]
    return "\n".join(lines)


def split_post(msg: str, limit: int = MAX_POST) -> list[str]:
    """A message as posts of at most `limit` characters, split between lines. Each part
    repeats the first line as "<first line>, part i/n:"; a single line over the limit is
    cut (KEV names and products are short; this only guards the post)."""
    if len(msg) <= limit:
        return [msg]
    head, *lines = msg.split("\n")
    label = head.rstrip(":")
    room = limit - len(label) - len(", part 999/999:") - 1
    chunks: list[list[str]] = [[]]
    size = 0
    for line in lines:
        if len(line) > room:
            line = line[: room - 1] + "…"
        if chunks[-1] and size + len(line) + 1 > room:
            chunks.append([])
            size = 0
        chunks[-1].append(line)
        size += len(line) + 1
    n = len(chunks)
    return ["\n".join([f"{label}, part {i}/{n}:", *c]) for i, c in enumerate(chunks, 1)]


def format_soc(hits: list[KevHit]) -> str | None:
    """The SOC channel: every new entry, with what it hits."""
    if not hits:
        return None
    lines = [f"SOC: new in KEV ({len(hits)}):"]
    for h in hits:
        lines.append(f"- {_head(h)} -> {h.where()}")
    return "\n".join(lines)


def watch(
    inv: Inventory,
    index: dict[str, dict[str, Any]],
    state: Path,
    findings: Callable[[], Iterable[Finding]],
    team_send: Callable[[str], None] | None = None,
    soc_send: Callable[[str], None] | None = None,
    *,
    catalogs: dict[str, dict[str, dict[str, Any]]] | None = None,
    catalog_send: dict[str, Callable[[str], None]] | None = None,
    opencve_url: str = "",
    dry_run: bool = False,
) -> WatchResult:
    """One run: new KEV entries since the last one, matched and posted. findings is only
    called when there is something new (it asks Dependency-Track), and at most once.
    catalogs (KevCache.by_source) and catalog_send (catalog -> sender) drive the
    per-catalog channels; a catalog without a sender keeps no record."""
    res = WatchResult()
    found: list[Finding] | None = None

    def get_findings() -> list[Finding]:
        nonlocal found
        if found is None:
            try:
                found = list(findings())
            except Exception as e:
                res.errors.append(f"Dependency-Track findings: {e}")
                found = []
        return found

    current = {c.upper() for c in index}
    sources = {_source(e) for e in index.values()}
    loaded = load_seen(state)
    channels = load_channels(state)
    dirty = False
    if loaded is None:
        res.baseline, res.baseline_sources = len(current), sorted(sources)
        seen, known, dirty = current, sources, True
    else:
        seen, known = loaded
        unseen = current - seen
        # a source seen for the first time: record its entries, don't post them
        quiet = {c for c in unseen if _source(index[c]) not in known}
        if quiet:
            res.baseline, res.baseline_sources = len(quiet), sorted(sources - known)
            seen, dirty = seen | quiet, True
        if sources - known:
            known, dirty = known | sources, True
        fresh = sorted(unseen - quiet, key=lambda c: (str(index[c].get("dateAdded", "")), c))
        if fresh:
            res.new = match(inv, [index[c] for c in fresh], get_findings())
            if not dry_run and _deliver(
                res,
                [
                    (team_send, format_team(res.new, inv, opencve_url), "chat"),
                    (soc_send, format_soc(res.new), "SOC chat"),
                ],
            ):
                append_log(state.parent / LOG_FILE, res.new)
                seen, dirty = seen | set(fresh), True

    for source, send in sorted((catalog_send or {}).items()):
        entries = {c.upper(): e for c, e in ((catalogs or {}).get(source) or {}).items()}
        if not entries:
            continue  # VulnCheck without a token (or unavailable): skip, keep the record
        if source not in channels:
            res.channel_baseline[source] = len(entries)
            channels[source], dirty = set(entries), True
            continue
        new = sorted(
            set(entries) - channels[source],
            key=lambda c: (str(entries[c].get("dateAdded", "")), c),
        )
        if not new:
            continue
        hits = match(inv, [entries[c] for c in new], get_findings())
        res.channel_new[source] = hits
        if not dry_run and _deliver(
            res, [(send, format_catalog(source, hits), f"{source} KEV channel")]
        ):
            channels[source], dirty = channels[source] | set(new), True

    if dirty and not dry_run:
        save_seen(state, seen, known, channels)
    return res


def _deliver(
    res: WatchResult, messages: list[tuple[Callable[[str], None] | None, str | None, str]]
) -> bool:
    """Send each message that has a sender, in parts when it is long (split_post); False
    (and an error) when any delivery failed. A failed part stops that message: the entries
    are retried whole on the next run."""
    ok = True
    for send, msg, what in messages:
        if send is None or msg is None:
            continue
        try:
            for part in split_post(msg):
                send(part)
        except Exception as e:
            ok = False
            res.errors.append(f"{what} delivery failed: {e}")
    return ok


def append_log(path: Path, hits: list[KevHit], now: datetime | None = None) -> None:
    """One JSON line per new entry, read by `vulnflow report` (the new-KEV section)."""
    at = (now or datetime.now(UTC)).isoformat(timespec="seconds")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        for h in hits:
            line = {
                "seen_at": at,
                "cve": h.cve,
                "vendor": h.vendor,
                "product": h.product,
                "name": h.name,
                "date_added": h.date_added,
                "ransomware": h.ransomware,
                "source": h.source,
                "findings": h.findings,
                "follows": h.follows,
            }
            f.write(json.dumps(line, ensure_ascii=False) + "\n")
