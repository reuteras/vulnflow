"""Offline tests: all HTTP goes through a fake transport."""

from __future__ import annotations

import base64
import json
import os
import pwd
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any, ClassVar
from unittest.mock import patch

import pytest

from vulnflow.clients import DefectDojo, DependencyTrack, OpenCVE
from vulnflow.config import PriorityRules, add_subscriptions, load_inventory, load_machines
from vulnflow.intel import Enricher, Signals
from vulnflow.jobs import dt_to_dojo, sync_inventory
from vulnflow.net import Http, Response
from vulnflow.priority import assess
from vulnflow.receiver import Pipeline, format_chat, make_handler, process_payload

ROOT = Path(__file__).resolve().parents[1]
INV = ROOT / "inventory" / "inventory.toml"

KEV_DOC = {
    "vulnerabilities": [
        {
            "cveID": "CVE-2024-3400",
            "dateAdded": "2024-04-12",
            "knownRansomwareCampaignUse": "Unknown",
            "vulnerabilityName": "Palo Alto Networks PAN-OS Command Injection Vulnerability",
        },
        {"cveID": "CVE-2023-4966", "dateAdded": "2023-10-18", "knownRansomwareCampaignUse": "Known"},
    ]
}


class FakeTransport:
    """Routes requests by substring match; records every call."""

    def __init__(self, routes: dict[str, object]):
        self.routes = routes
        # body typed Any: tests json.loads()/decode() it directly
        self.calls: list[tuple[str, str, dict, Any]] = []

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append((method, url, dict(headers), body))
        for key, val in self.routes.items():
            m, _, frag = key.partition(" ")
            if m == method and frag in url:
                if callable(val):
                    return val(method, url, headers, body)
                if isinstance(val, Response):
                    return val
                return Response(200, json.dumps(val).encode(), {})
        return Response(404, b'{"detail":"not found"}', {})


def intel_routes(
    epss: dict[str, float] | None = None, sightings: dict[str, list[str]] | None = None
) -> dict[str, object]:
    epss = epss or {}
    sightings = sightings or {}

    def epss_route(m, url, h, b):
        ids = url.split("cve=")[1].split(",")
        rows = [{"cve": c, "epss": str(epss[c]), "percentile": "0.9"} for c in ids if c in epss]
        return Response(200, json.dumps({"data": rows}).encode(), {})

    def circl_route(m, url, h, b):
        q = dict(p.split("=", 1) for p in url.split("?", 1)[1].split("&"))
        assert q["per_page"] == "1"
        n = sightings.get(q["vuln_id"], []).count(q["type"])
        return Response(200, json.dumps({"metadata": {"count": n}, "data": []}).encode(), {})

    return {
        "GET known_exploited_vulnerabilities.json": KEV_DOC,
        "GET api.first.org/data/v1/epss": epss_route,
        "GET /api/sighting/": circl_route,
    }


@pytest.fixture
def inv():
    return load_inventory(INV)


def make_enricher(tmp_path, **kw) -> tuple[Enricher, FakeTransport]:
    t = FakeTransport(intel_routes(**kw))
    return Enricher(cache_dir=tmp_path, transport=t), t


# ----------------------------------------------------------------------- inventory
def test_inventory_loads_teams_and_rules(inv):
    assert set(inv.teams) == {
        "sysadm",
        "users",
        "dev",
        "network",
        "virt",
        "platform",
        "workplace",
        "msinfra",
        "itmgmt",
        "apps",
    }
    assert inv.teams["itmgmt"].products["simple-help"] == ["simplehelp"]
    assert inv.teams["network"].products["citrix"] == [
        "netscaler_application_delivery_controller",
        "netscaler_gateway",
    ]
    assert inv.teams["virt"].dtrack_tag == "team-virt"
    s = inv.teams["sysadm"]
    assert s.opencve_project == "sysadm" and s.dtrack_tag == "team-sysadm"
    assert s.products["debian"] == ["debian_linux"] and s.products["linux"] == ["linux_kernel"]
    assert inv.teams["users"].products["apple"] == ["macos"]
    assert inv.rules.chat_min_tier == 2 and inv.rules.ignore_event_types == ["references"]
    assert inv.team_for_opencve_project("dev").key == "dev"


# ------------------------------------------------------------------------ priority
@pytest.mark.parametrize(
    "cvss,sig,tier",
    [
        (5.0, Signals("C", kev=True), 1),
        (None, Signals("C", sightings={"exploited": 2}), 1),
        (6.0, Signals("C", epss=0.4), 2),
        (9.8, Signals("C", epss=0.02), 2),
        (9.8, Signals("C", epss=0.001), 3),
        (7.5, Signals("C"), 3),
        (5.0, Signals("C", epss=0.001), 4),
        (None, Signals("C"), 4),
    ],
)
def test_assess_tiers(cvss, sig, tier):
    assert assess(cvss, sig, PriorityRules()).tier == tier


def test_assess_explains_missing_cvss():
    v = assess(None, Signals("C"), PriorityRules())
    assert any("unenriched" in r for r in v.reasons)


# --------------------------------------------------------------------- enrichment
def test_enricher_combines_sources_and_caches_kev(tmp_path):
    e, t = make_enricher(
        tmp_path,
        epss={"CVE-2024-3400": 0.94},
        sightings={"CVE-2024-1111": ["seen", "exploited", "seen"]},
    )
    out = e.enrich(["cve-2024-3400", "CVE-2023-4966", "CVE-2024-1111", "CVE-2024-3400"])
    assert set(out) == {"CVE-2024-3400", "CVE-2023-4966", "CVE-2024-1111"}
    assert out["CVE-2024-3400"].kev and out["CVE-2024-3400"].epss == pytest.approx(0.94)
    assert out["CVE-2023-4966"].kev_ransomware
    assert out["CVE-2024-1111"].sightings == {"seen": 2, "exploited": 1}
    assert (tmp_path / "kev.json").is_file()
    # KEV URL must not get a trailing slash
    kev_urls = [u for m, u, *_ in t.calls if "known_exploited" in u]
    assert kev_urls == [
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    ]
    # second call: KEV from memory, no new download
    e.enrich(["CVE-2024-3400"])
    assert len([u for m, u, *_ in t.calls if "known_exploited" in u]) == 1


def test_enricher_survives_source_failure(tmp_path):
    t = FakeTransport(
        {
            "GET known_exploited": Response(500, b"boom", {}),
            **{k: v for k, v in intel_routes(epss={"CVE-1": 0.5}).items() if "known" not in k},
        }
    )
    e = Enricher(cache_dir=tmp_path, transport=t)
    e.kev.http.retries = 0
    out = e.enrich(["CVE-1"])
    assert out["CVE-1"].epss == 0.5 and not out["CVE-1"].kev
    assert any(err.startswith("kev:") for err in out["CVE-1"].errors)


def test_enricher_respects_disabled_sources(tmp_path):
    t = FakeTransport({})
    e = Enricher(cache_dir=tmp_path, use_kev=False, use_epss=False, use_circl=False, transport=t)
    e.enrich(["CVE-2024-3400"])
    assert t.calls == []  # nothing leaves the box


# ---------------------------------------------------------------------- receiver
PAYLOAD = {
    "organization": "example-corp",
    "project": "sysadm",
    "notification": "webhook",
    "period": {"start": "2026-11-19T05:00:00Z", "end": "2026-11-19T06:00:00Z"},
    "changes": [
        {
            "cve": {"cve_id": "CVE-2024-3400", "description": "PAN-OS cmd injection", "cvss31": 10.0},
            "events": [{"type": "first_time", "details": ["paloaltonetworks"]}],
        },
        {
            "cve": {"cve_id": "CVE-2026-0001", "description": "minor", "cvss31": 4.3},
            "events": [{"type": "first_time", "details": ["debian"]}],
        },
        {
            "cve": {"cve_id": "CVE-2026-0002", "description": "refs only", "cvss31": 9.1},
            "events": [{"type": "references", "details": {}}],
        },
        {
            "cve": {"cve_id": "CVE-2026-0003", "description": "no score yet", "cvss31": None},
            "events": [{"type": "first_time", "details": ["debian"]}],
        },
    ],
}


def test_process_payload_routes_ranks_and_filters(inv, tmp_path):
    e, _ = make_enricher(tmp_path, epss={"CVE-2024-3400": 0.94, "CVE-2026-0001": 0.0004})
    alerts = process_payload(PAYLOAD, inv, e)
    ids = [a.cve for a in alerts]
    assert "CVE-2026-0002" not in ids  # references-only change ignored
    assert ids[0] == "CVE-2024-3400" and alerts[0].tier == 1 and alerts[0].team == "sysadm"
    by = {a.cve: a for a in alerts}
    assert by["CVE-2026-0001"].tier == 4
    assert by["CVE-2026-0003"].cvss31 is None and by["CVE-2026-0003"].tier == 4


def test_opencve_kev_added_event_makes_p1_before_our_kev_copy_has_it(inv, tmp_path):
    from vulnflow.receiver import kev_added

    # the shape in opencve-kb (2026-11-26) and v3.1.0's kev_added trigger
    event = {
        "type": "metrics",
        "details": {
            "added": {"kev": {"dateAdded": "2026-11-24T00:00:00+00:00", "dueDate": "x"}},
            "removed": {},
            "updated": {},
        },
    }
    assert kev_added([event]) == "2026-11-24T00:00:00+00:00"
    assert kev_added([{"type": "metrics", "details": {"added": {"epss": {}}}}]) is None
    junk: list[Any] = [{"type": "metrics", "details": None}, "junk"]
    assert kev_added(junk) is None
    e, _ = make_enricher(tmp_path)  # CVE-2026-0001 is not in the cached KEV file
    change = {"cve": {"cve_id": "CVE-2026-0001", "cvss31": 4.3}, "events": [event]}
    (a,) = process_payload({**PAYLOAD, "changes": [change]}, inv, e)
    assert a.tier == 1 and a.kev and a.reasons == ["in CISA KEV"]


def test_unknown_project_is_unrouted(inv, tmp_path):
    e, _ = make_enricher(tmp_path)
    alerts = process_payload({**PAYLOAD, "project": "nope"}, inv, e)
    assert {a.team for a in alerts} == {"unrouted"}


def test_format_chat_only_hot_tiers(inv, tmp_path):
    e, _ = make_enricher(tmp_path, epss={"CVE-2024-3400": 0.94})
    msg = format_chat(process_payload(PAYLOAD, inv, e), inv, "http://opencve.local")
    assert msg is not None and msg.startswith("@sysadm")
    assert "CVE-2024-3400" in msg and "http://opencve.local/cve/CVE-2024-3400" in msg
    assert "CVE-2026-0001" not in msg and "other change(s) in the log" in msg


def test_noisy_product_channel_takes_alerts_from_team_chat(inv, tmp_path, monkeypatch):
    from vulnflow.config import ChatChannel
    from vulnflow.receiver import channel_matches, route_channels

    e, _ = make_enricher(tmp_path, epss={"CVE-2024-3400": 0.94})
    alerts = process_payload(PAYLOAD, inv, e)
    kernel = ChatChannel("linux-kernel", ["linux:linux_kernel"])
    vendor = ChatChannel("palo", ["paloaltonetworks"])
    a = next(x for x in alerts if x.cve == "CVE-2024-3400")
    a.subscribed = ["linux", "linux$PRODUCT$linux_kernel"]
    assert channel_matches(kernel, a) and not channel_matches(vendor, a)
    a.subscribed = ["linux$PRODUCT$linux_kernel_rt"]  # a different product of the vendor
    assert not channel_matches(kernel, a)
    a.subscribed = ["paloaltonetworks$PRODUCT$pan-os"]
    assert channel_matches(vendor, a) and not channel_matches(kernel, a)
    a.subscribed = ["linux$PRODUCT$linux_kernel"]
    rest, routed = route_channels(alerts, [vendor, kernel])
    assert a not in rest and routed == {"linux-kernel": [a]}

    team: list[str] = []
    chan: list[str] = []
    real = process_payload

    def tagged(*args, **kw):  # the P1 is a kernel CVE
        out = real(*args, **kw)
        for x in out:
            if x.cve == "CVE-2024-3400":
                x.subscribed = ["linux$PRODUCT$linux_kernel"]
        return out

    monkeypatch.setattr("vulnflow.receiver.process_payload", tagged)
    senders = {"linux-kernel": chan.append}

    def pipe(name, **kw):
        return Pipeline(inv, e, tmp_path / name, chat_sender=team.append, **kw)

    pipe("a.jsonl", channels=[kernel], channel_senders=senders).handle(PAYLOAD)
    assert len(chan) == 1 and chan[0].startswith("#linux-kernel: 1 CVE(s)") and "team sysadm" in chan[0]
    assert "@sysadm" not in chan[0]
    assert all("CVE-2024-3400" not in t for t in team)  # left the team channel
    # no webhook for the channel: the alert stays in team chat
    team.clear()
    pipe("b.jsonl", channels=[kernel]).handle(PAYLOAD)
    assert len(team) == 1 and "CVE-2024-3400" in team[0]

    def broken(text: str) -> None:
        raise OSError("chat down")

    # a failing channel doesn't stop the handling
    team.clear()
    pipe("c.jsonl", channels=[kernel], channel_senders={"linux-kernel": broken}).handle(PAYLOAD)
    assert all("CVE-2024-3400" not in t for t in team)
    # min_tier above the alert's tier: not posted to the channel, and still not in team chat
    chan.clear()
    strict = ChatChannel("linux-kernel", ["linux:linux_kernel"], min_tier=1)
    payload: Any = PAYLOAD
    only = [c for c in payload["changes"] if c["cve"]["cve_id"] == "CVE-2024-3400"]
    quiet = {**payload, "changes": only}
    monkeypatch.setattr(
        "vulnflow.receiver.process_payload",
        lambda *a, **k: [
            replace(x, tier=2, subscribed=["linux$PRODUCT$linux_kernel"]) for x in real(*a, **k)
        ],
    )
    team.clear()
    pipe("d.jsonl", channels=[strict], channel_senders=senders).handle(quiet)
    assert chan == [] and team == []


def test_noisy_product_channel_posts_once_for_all_teams(inv, tmp_path):
    """OpenCVE sends each team's project its own webhook: a shared channel posts the CVE
    change once, naming every team it reaches, also across a receiver restart."""
    from vulnflow.config import ChatChannel

    inv.teams["sysadm"].products["linux"] = ["linux_kernel"]
    inv.teams["users"].products["linux"] = ["linux_kernel"]
    inv.teams["dev"].vendors.append("linux")
    e, _ = make_enricher(tmp_path, epss={"CVE-2024-3400": 0.94})
    raw = {"raw": ["linux$PRODUCT$linux_kernel"], "human": ["Linux Kernel"]}
    change = {
        "cve": {"cve_id": "CVE-2024-3400", "description": "x", "cvss31": 9.8, "subscriptions": raw},
        "events": [{"type": "first_time", "details": []}],
    }

    def payload(project: str) -> dict:
        return {**PAYLOAD, "project": project, "changes": [change]}

    kernel = ChatChannel("linux-kernel", ["linux:linux_kernel"])
    posted: list[str] = []
    team: list[str] = []

    def pipe(sender=posted.append, log="alerts.jsonl"):
        return Pipeline(
            inv,
            e,
            tmp_path / log,
            chat_sender=team.append,
            channels=[kernel],
            channel_senders={"linux-kernel": sender},
        )

    p = pipe()
    p.handle(payload("sysadm"))
    assert len(posted) == 1 and "teams sysadm, dev, users," in posted[0] and team == []
    p.handle(payload("users"))  # the same change through the next team's project
    pipe().handle(payload("dev"))  # and after a restart
    assert len(posted) == 1 and team == []
    seen = tmp_path / "alerts.channels-seen.json"
    old = {k: t - 25 * 3600 for k, t in json.loads(seen.read_text()).items()}
    seen.write_text(json.dumps(old))
    pipe().handle(payload("users"))  # 24 h later it is posted again
    assert len(posted) == 2 and "teams users, dev, sysadm," in posted[1]

    def broken(text: str) -> None:
        raise OSError("chat down")

    # a failed delivery isn't recorded: the next team's webhook tries again
    pipe(broken, "f.jsonl").handle(payload("sysadm"))
    pipe(log="f.jsonl").handle(payload("users"))
    assert len(posted) == 3
    # an unreadable record starts empty rather than stopping the receiver
    (tmp_path / "g.channels-seen.json").write_text("junk")
    pipe(log="g.jsonl").handle(payload("dev"))
    assert len(posted) == 4 and "teams dev, sysadm, users," in posted[3]


def test_chat_channel_warnings(inv):
    from vulnflow.config import ChatChannel, chat_channel_warnings

    inv.teams["dev"].vendors.append("linux")
    chans = {"k": ChatChannel("k", ["linux:linux_kernel", "linux", "paloaltonetworks", "nobody"])}
    w = chat_channel_warnings(chans, inv.teams)
    assert len(w) == 2
    assert "team(s) ['dev'] subscribe to all of 'linux'" in w[0] and 'match = ["linux"]' in w[0]
    assert "'nobody': no team subscribes" in w[1]
    inv.teams["dev"].products["linux"] = ["linux_kernel"]  # vendor and product: both reported
    assert chat_channel_warnings(chans, inv.teams) == w[1:]


def test_chat_channels_in_machines_toml(tmp_path):
    from vulnflow.config import chat_webhook_env

    inv = load_inventory(INV)
    f = tmp_path / "m.toml"
    f.write_text('[chat.linux-kernel]\nmatch = ["linux:linux_kernel", "debian"]\nmin_tier = 3\n')
    ch = load_machines(f, inv.teams).chat_channels["linux-kernel"]
    assert (ch.match, ch.min_tier) == (["linux:linux_kernel", "debian"], 3)
    assert ch.webhook_env == chat_webhook_env("linux-kernel") == "VULNFLOW_CHAT_WEBHOOK_LINUX_KERNEL"
    for bad in (
        '[chat.soc]\nmatch = ["linux"]',  # reserved
        '[chat."Bad Name"]\nmatch = ["linux"]',
        "[chat.x]\n",  # no match
        '[chat.x]\nmatch = ["Linux Kernel"]',
        '[chat.x]\nmatch = ["linux"]\nmin_tier = 9',
        '[chat.x]\nmatch = ["linux"]\nteam = "dev"',
    ):
        f.write_text(bad)
        with pytest.raises(SystemExit):
            load_machines(f, inv.teams)


def test_soc_channel_gets_every_p1_across_teams(inv, tmp_path):
    from vulnflow.receiver import format_soc

    e, _ = make_enricher(tmp_path, epss={"CVE-2024-3400": 0.94, "CVE-2026-0001": 0.2})
    alerts = process_payload(PAYLOAD, inv, e)
    assert {a.cve: a.tier for a in alerts}["CVE-2024-3400"] == 1
    msg = format_soc(alerts, 1, "http://opencve.local")
    assert msg is not None and msg.startswith("SOC: 1 CVE(s) to look at")
    assert "@sysadm" not in msg and "team sysadm" in msg
    assert "http://opencve.local/cve/CVE-2024-3400" in msg and "CVE-2026-0001" not in msg
    assert "CVE-2026-0001" in (format_soc(alerts, 2) or "")  # P2 only with min tier 2

    team: list[str] = []
    soc: list[str] = []

    def broken(text: str) -> None:
        raise OSError("chat down")

    # an unknown project is unrouted: no team mention, but the SOC still sees its P1
    pipe = Pipeline(inv, e, tmp_path / "a.jsonl", chat_sender=team.append, soc_sender=soc.append)
    pipe.handle({**PAYLOAD, "project": "nope"})
    assert len(soc) == 1 and "team unrouted" in soc[0]
    # one failing sender doesn't stop the other, either way round
    Pipeline(inv, e, tmp_path / "b.jsonl", chat_sender=broken, soc_sender=soc.append).handle(PAYLOAD)
    assert len(soc) == 2 and "team sysadm" in soc[1]
    team.clear()
    Pipeline(inv, e, tmp_path / "c.jsonl", chat_sender=team.append, soc_sender=broken).handle(PAYLOAD)
    assert len(team) == 1 and team[0].startswith("@sysadm")
    # nothing at the SOC's tier: no SOC message
    changes: Any = PAYLOAD["changes"]
    quiet = {**PAYLOAD, "changes": [c for c in changes if c["cve"]["cve_id"] != "CVE-2024-3400"]}
    Pipeline(inv, e, tmp_path / "d.jsonl", soc_sender=soc.append).handle(quiet)
    assert len(soc) == 2


def _kev_entry(cve: str, vendor: str, product: str, added: str, ransomware: str = "Unknown"):
    return {
        "cveID": cve,
        "vendorProject": vendor,
        "product": product,
        "vulnerabilityName": f"{product} bug",
        "dateAdded": added,
        "knownRansomwareCampaignUse": ransomware,
    }


def _kev_state(state: Path) -> tuple[set[str], set[str]]:
    """kev-watch's (seen CVE ids, sources), which must exist by then."""
    from vulnflow import kevwatch

    loaded = kevwatch.load_seen(state)
    assert loaded is not None
    return loaded


def test_kev_watch_baseline_match_post_and_retry(inv, tmp_path):
    from vulnflow import kevwatch

    state = tmp_path / "kev-seen.json"
    index = {"CVE-2020-0001": _kev_entry("CVE-2020-0001", "Microsoft", "Windows", "2020-01-01")}
    asked: list[str] = []

    def findings():
        asked.append("dt")
        return [
            ("dev", "container:app@1.0", "openssl 3.0.1", "CVE-2026-0010"),
            ("dev", "code:web@2", "openssl 3.0.1", "CVE-2026-0010"),
        ]

    team: list[str] = []
    soc: list[str] = []
    # first run: record, post nothing, don't ask DT
    res = kevwatch.watch(inv, index, state, findings, team.append, soc.append)
    assert res.baseline == 1 and not res.new and not team and not soc and not asked
    assert _kev_state(state)[0] == {"CVE-2020-0001"}

    index |= {
        "CVE-2026-0010": _kev_entry("CVE-2026-0010", "OpenSSL", "OpenSSL", "2026-11-25"),
        # "Palo Alto Networks" matches the NVD slug paloaltonetworks only after normalising;
        # here the network team follows citrix, and "Citrix" does
        "CVE-2026-0011": _kev_entry("CVE-2026-0011", "Citrix", "NetScaler", "2026-11-25", "Known"),
        "CVE-2026-0012": _kev_entry("CVE-2026-0012", "Acme", "Widget", "2026-11-24"),
    }
    assert kevwatch.followers(inv, "Citrix") == ["network"]
    assert kevwatch.followers(inv, "Debian ") == ["sysadm"]
    # dry run: shows, posts and records nothing
    res = kevwatch.watch(inv, index, state, findings, team.append, soc.append, dry_run=True)
    assert [h.cve for h in res.new] == ["CVE-2026-0012", "CVE-2026-0010", "CVE-2026-0011"]
    assert not team and _kev_state(state)[0] == {"CVE-2020-0001"}

    # a failed delivery keeps them unseen, so the next run retries
    def broken(text):
        raise OSError("chat down")

    res = kevwatch.watch(inv, index, state, findings, broken, soc.append)
    assert res.errors == ["chat delivery failed: chat down"] and len(soc) == 1
    assert _kev_state(state)[0] == {"CVE-2020-0001"}
    soc.clear()
    res = kevwatch.watch(
        inv, index, state, findings, team.append, soc.append, opencve_url="https://o.example"
    )
    assert not res.errors and _kev_state(state)[0] == set(index)
    logged = [json.loads(x)["cve"] for x in (tmp_path / kevwatch.LOG_FILE).read_text().splitlines()]
    assert logged == ["CVE-2026-0012", "CVE-2026-0010", "CVE-2026-0011"]  # once, after delivery
    (msg,) = team
    assert msg.startswith("@dev @network New in KEV (2):")
    assert "CVE-2026-0012" not in msg  # matches nothing of ours: SOC only
    assert "open finding, team dev: code:web@2: openssl 3.0.1; container:app@1.0: openssl 3.0.1" in msg
    assert (
        "CVE-2026-0011 Citrix NetScaler: NetScaler bug (CISA KEV, added 2026-11-25, ransomware use)"
        in msg
    )
    assert "vendor followed by: network" in msg and "https://o.example/cve/CVE-2026-0010" in msg
    (s,) = soc
    assert "CVE-2026-0012 Acme Widget: Widget bug (CISA KEV, added 2026-11-24) -> nothing of ours" in s
    assert "CVE-2026-0010" in s and "findings in dev" in s
    # nothing new: no message, DT not asked again
    asked.clear()
    team.clear()
    assert not kevwatch.watch(inv, index, state, findings, team.append).new
    assert not team and not asked


def test_kev_watch_matches_machines_toml_subscriptions(tmp_path, monkeypatch, capsys):
    """dt2dojo and kev-watch merge [subscriptions.*] from machines.toml, like sync does."""
    from vulnflow.__main__ import main

    catalog = {"vulnerabilities": [_kev_entry("CVE-2020-0001", "Microsoft", "Windows", "2020-01-01")]}
    t = FakeTransport(
        {
            "GET known_exploited_vulnerabilities.json": lambda m, u, h, b: Response(
                200, json.dumps(catalog).encode(), {}
            )
        }
    )
    monkeypatch.setattr("vulnflow.net.urllib_transport", t)
    for k, v in {
        "VULNFLOW_CHAT_WEBHOOK": "",
        "VULNFLOW_SOC_WEBHOOK": "",
        "VULNFLOW_ENRICH_KEV": "1",
        "DT_API_KEY": "",
    }.items():
        monkeypatch.setenv(k, v)
    mf = tmp_path / "machines.toml"
    mf.write_text('[subscriptions.dev]\nvendors = ["veeam"]\n')
    env_file = tmp_path / ".env"
    env_file.write_text("")
    args = ["--env-file", str(env_file), "--inventory", str(INV), "--data-dir", str(tmp_path)]
    args += ["--machines", str(mf), "kev-watch", "--dry-run"]
    (tmp_path / "kev-seen.json").write_text(json.dumps({"seen": []}))
    catalog["vulnerabilities"].append(
        _kev_entry("CVE-2026-0020", "Veeam", "Backup & Replication", "2026-11-26")
    )
    assert main(args) == 0
    out = capsys.readouterr().out
    assert "new   CVE-2026-0020 Veeam Backup & Replication (CISA KEV) -> dev follows" in out


def test_kev_watch_cli_posts_to_both_webhooks(inv, tmp_path, monkeypatch, capsys):
    from vulnflow.__main__ import main

    catalog = {"vulnerabilities": [_kev_entry("CVE-2020-0001", "Microsoft", "Windows", "2020-01-01")]}
    posted: list[tuple[str, str]] = []

    def hook(m, url, h, b):
        posted.append((url, json.loads(b)["text"]))
        return Response(200, b"ok", {})

    t = FakeTransport(
        {
            "GET known_exploited_vulnerabilities.json": lambda m, u, h, b: Response(
                200, json.dumps(catalog).encode(), {}
            ),
            "POST chat.example/hooks/team": hook,
            "POST chat.example/hooks/soc": hook,
        }
    )
    monkeypatch.setattr("vulnflow.net.urllib_transport", t)
    for k, v in {
        "VULNFLOW_CHAT_WEBHOOK": "http://chat.example/hooks/team",
        "VULNFLOW_SOC_WEBHOOK": "http://chat.example/hooks/soc",
        "VULNFLOW_ENRICH_KEV": "1",
        "DT_API_KEY": "",
    }.items():
        monkeypatch.setenv(k, v)
    env_file = tmp_path / ".env"
    env_file.write_text("")
    args = ["--env-file", str(env_file), "--inventory", str(INV), "--data-dir", str(tmp_path)]
    assert main([*args, "kev-watch"]) == 0
    assert "first run, 1 KEV entries recorded" in capsys.readouterr().out and not posted
    catalog["vulnerabilities"].append(_kev_entry("CVE-2026-0011", "Citrix", "NetScaler", "2026-11-25"))
    (tmp_path / "kev.json").unlink()  # the cache would hide the new catalog for an hour
    assert main([*args, "kev-watch"]) == 0
    assert (
        "new   CVE-2026-0011 Citrix NetScaler (CISA KEV) -> network follows" in capsys.readouterr().out
    )
    assert [u.rsplit("/", 1)[1] for u, _ in posted] == ["team", "soc"]
    assert posted[0][1].startswith("@network New in KEV (1):")


def _vulncheck_record(cve: str, vendor: str, product: str, added: str, **extra: Any) -> dict:
    """One record as api.vulncheck.com/v3/index/vulncheck-kev returned it (2026-11-27)."""
    return {
        "vendorProject": vendor,
        "product": product,
        "shortDescription": f"{product} lets anyone in.",
        "vulnerabilityName": f"{vendor} {product} Improper Input Validation",
        "required_action": "Apply remediations or mitigations per vendor instructions.",
        "knownRansomwareCampaignUse": "Unknown",
        "cve": [cve],
        "cwes": [],
        "vulncheck_xdb": [],
        "vulncheck_reported_exploitation": [{"url": "https://example.org/x", "date_added": added}],
        "reported_exploited_by_vulncheck_canaries": False,
        "date_added": added,
        "updated_at": added,
        **extra,
    }


def vulncheck_routes(token: str, pages: list[list[dict]]) -> tuple[dict[str, object], list[str]]:
    """A fake VulnCheck KEV index: cursor paging as the live API does it (the last page is
    empty and has no next_cursor). Returns the routes and the queries asked."""
    asked: list[str] = []

    def route(m, url, h, b):
        assert h["Authorization"] == f"Bearer {token}" and h["Accept"] == "application/json"
        query = url.split("vulncheck-kev", 1)[1]
        asked.append(query)
        if query == "?start_cursor&limit=2000":
            n = 0
        else:
            assert query.startswith("?cursor=") and query.endswith("&limit=2000"), query
            n = int(query[len("?cursor=") :].split("&")[0].replace("c%2Fp%2B", ""))
        meta: dict[str, Any] = {"index": "vulncheck-kev", "limit": 2000}
        if n + 1 < len(pages):
            meta["next_cursor"] = f"c/p+{n + 1}"  # quoted on the way back
        return Response(200, json.dumps({"_meta": meta, "data": pages[n]}).encode(), {})

    return {"GET api.vulncheck.com/v3/index/vulncheck-kev": route}, asked


def test_vulncheck_kev_pages_merges_labels_and_falls_back(tmp_path):
    from vulnflow.intel import KevCache, VulnCheckKev, kev_label, kev_source

    token = secrets.token_hex(16)
    catalog = {
        "vulnerabilities": [_kev_entry("CVE-2024-3400", "Palo Alto Networks", "PAN-OS", "2024-04-12")]
    }
    pages = [
        [
            _vulncheck_record("CVE-2024-3400", "Palo Alto", "PAN-OS", "2024-04-11T00:00:00Z"),
            _vulncheck_record(
                "cve-2026-0100",
                "Linux",
                "Kernel",
                "2026-10-19T00:00:00Z",
                knownRansomwareCampaignUse="Known",
            ),
        ],
        [_vulncheck_record("CVE-2026-0101", "Acme", "Widget", "2026-11-01T00:00:00Z")],
        [],
    ]
    routes, asked = vulncheck_routes(token, pages)
    t = FakeTransport({**routes, "GET known_exploited_vulnerabilities.json": catalog})
    kev = KevCache(tmp_path, transport=t, vulncheck=VulnCheckKev(tmp_path, token, transport=t)).index()
    assert asked == [
        "?start_cursor&limit=2000",
        "?cursor=c%2Fp%2B1&limit=2000",
        "?cursor=c%2Fp%2B2&limit=2000",
    ]
    assert set(kev) == {"CVE-2024-3400", "CVE-2026-0100", "CVE-2026-0101"}
    # in both: CISA's entry stays (its name and date), labelled CISA
    assert kev["CVE-2024-3400"]["vendorProject"] == "Palo Alto Networks"
    assert kev_label(kev, "cve-2024-3400") == "CISA KEV"
    assert kev["CVE-2026-0100"] == {
        "cveID": "CVE-2026-0100",
        "vendorProject": "Linux",
        "product": "Kernel",
        "vulnerabilityName": "Linux Kernel Improper Input Validation",
        "shortDescription": "Kernel lets anyone in.",
        "requiredAction": "Apply remediations or mitigations per vendor instructions.",
        "knownRansomwareCampaignUse": "Known",
        "dateAdded": "2026-10-19",
        "kevSource": "VulnCheck",
    }
    assert kev_label(kev, "CVE-2026-0101") == "VulnCheck KEV"
    assert kev_source({"CVE-2026-0101"}, "CVE-2026-0101") == "CISA"  # a bare set: no source known
    assert (tmp_path / "vulncheck-kev.json").is_file()

    # cached for 6 h: a new cache object downloads nothing
    asked.clear()
    cache = KevCache(tmp_path, transport=t, vulncheck=VulnCheckKev(tmp_path, token, transport=t))
    assert set(cache.index()) == set(kev)
    assert not asked
    # each catalog as it lists it (the per-catalog channels): VulnCheck's own entry too
    by = cache.by_source()
    assert set(by["CISA"]) == {"CVE-2024-3400"}
    assert (
        set(by["VulnCheck"]) == set(kev) and by["VulnCheck"]["CVE-2024-3400"]["kevSource"] == "VulnCheck"
    )

    # stale copy and VulnCheck down: the old copy is used
    old = (tmp_path / "vulncheck-kev.json").stat().st_mtime - 7 * 3600
    os.utime(tmp_path / "vulncheck-kev.json", (old, old))
    down = FakeTransport(
        {
            "GET api.vulncheck.com": Response(401, b'{"error":true}', {}),
            "GET known_exploited_vulnerabilities.json": catalog,
        }
    )
    vc = VulnCheckKev(tmp_path, token, transport=down)
    assert set(KevCache(tmp_path, transport=down, vulncheck=vc).index()) == set(kev)
    # no copy at all: CISA only, nothing raised
    (tmp_path / "vulncheck-kev.json").unlink()
    cache = KevCache(tmp_path, transport=down, vulncheck=vc)
    assert set(cache.index()) == {"CVE-2024-3400"} and set(cache.by_source()) == {"CISA"}


def test_vulncheck_kev_reaches_signals_and_ranking():
    from vulnflow.clients import DTProject
    from vulnflow.priority import threat
    from vulnflow.ranking import rank_finding

    kev = {
        "CVE-2026-0100": {"cveID": "CVE-2026-0100", "kevSource": "VulnCheck"},
        "CVE-2024-3400": {"cveID": "CVE-2024-3400", "kevSource": "CISA"},
    }
    row, why = threat(5.0, Signals("CVE-2026-0100", kev=True, kev_source="VulnCheck"), PriorityRules())
    assert row == 0 and why == ["in VulnCheck KEV"]
    p = DTProject("u1", "container:app", "1.0", True, ["team-dev"])
    f = {
        "vulnerability": {"vulnId": "CVE-2026-0100", "cvssV3BaseScore": 5.0},
        "component": {"name": "x"},
    }
    verdict, _, _ = rank_finding(p, f, PriorityRules(), kev, None)
    assert "in VulnCheck KEV" in verdict.reasons
    verdict, _, _ = rank_finding(p, f, PriorityRules(), set(kev), None)  # ids only: CISA
    assert "in CISA KEV" in verdict.reasons


def _alias_portfolio() -> tuple[FakePortfolio, dict[str, Any]]:
    """Three findings DT filed under non-CVE ids whose CVE is in KEV (seen live 2026-12-05),
    and one that is in no catalog."""

    def f(n: int, comp: str, vid: str, aliases: list[dict[str, str]]) -> dict[str, Any]:
        return {
            "component": {"uuid": f"c{n}", "name": comp, "version": "1"},
            "vulnerability": {
                "uuid": f"v{n}",
                "vulnId": vid,
                "source": "OSV",
                "severity": "MEDIUM",
                "cvssV3BaseScore": 5.0,
                "aliases": aliases,
            },
            "analysis": {},
        }

    findings = [
        f(1, "brotli", "GO-2026-6888", [{"cveId": "CVE-2026-111497", "ghsaId": "GHSA-9v8h-qqgm-4m35"}]),
        f(2, "curl", "DEBIAN-CVE-2026-11856", []),
        f(3, "werkzeug", "GHSA-f9vj-2wh5-fj8j", [{"cveId": "CVE-2024-49766"}]),
        f(4, "zlib", "GHSA-xxxx-yyyy-zzzz", [{"cveId": "CVE-2026-1"}]),
    ]
    project = {
        "uuid": "p1",
        "name": "container:app",
        "version": "1",
        "active": True,
        "tags": [{"name": "team-dev"}],
    }
    kev = {
        "CVE-2026-111497": {"cveID": "CVE-2026-111497", "kevSource": "CISA"},
        "CVE-2026-11856": {"cveID": "CVE-2026-11856", "kevSource": "VulnCheck"},
        "CVE-2024-49766": {"cveID": "CVE-2024-49766", "kevSource": "VulnCheck"},
    }
    return FakePortfolio([project], {"p1": findings}), kev


def test_kev_is_matched_by_alias_and_debian_record(inv):
    from vulnflow import report as rp
    from vulnflow.clients import DTProject
    from vulnflow.findrows import load_findings
    from vulnflow.intel import kev_id, vuln_ids
    from vulnflow.ranking import rank_finding, to_ranked

    fake, kev = _alias_portfolio()
    go, deb, ghsa, other = (f["vulnerability"] for f in fake.findings["p1"])
    assert vuln_ids(go) == ["GO-2026-6888", "CVE-2026-111497", "GHSA-9V8H-QQGM-4M35"]
    assert vuln_ids(deb) == ["DEBIAN-CVE-2026-11856", "CVE-2026-11856"]
    assert [kev_id(kev, v) for v in (go, deb, ghsa, other)] == [
        "CVE-2026-111497",
        "CVE-2026-11856",
        "CVE-2024-49766",
        "",
    ]

    p = DTProject("p1", "container:app", "1", True, ["team-dev"])
    f = fake.findings["p1"][0]
    verdict, cvss, epss = rank_finding(p, f, PriorityRules(), kev, None)
    assert verdict.tier == 1
    assert "in CISA KEV" in verdict.reasons and "KEV lists it as CVE-2026-111497" in verdict.reasons
    assert to_ranked("dev", p, f, verdict, cvss, epss, kev).kev is True
    verdict, _, _ = rank_finding(p, fake.findings["p1"][3], PriorityRules(), kev, None)
    assert verdict.tier != 1 and not any("KEV" in r for r in verdict.reasons)

    dt = DependencyTrack("http://dt", "k", transport=fake)
    rows = {r.vuln_id: r for r in load_findings(inv, dt, kev, [])}  # the TUI and /triage
    assert [(rows[v].kev, rows[v].kev_source) for v in sorted(rows)] == [
        (True, "VulnCheck"),  # DEBIAN-CVE-2026-11856
        (True, "VulnCheck"),  # GHSA-f9vj-2wh5-fj8j
        (False, ""),  # GHSA-xxxx-yyyy-zzzz
        (True, "CISA"),  # GO-2026-6888
    ]
    found = rp.collect_findings(inv, dt, [], kev)  # the reports and the fixes file
    assert sorted(f.vuln_id for f in found.values() if rp.is_kev(f, kev)) == [
        "DEBIAN-CVE-2026-11856",
        "GHSA-f9vj-2wh5-fj8j",
        "GO-2026-6888",
    ]


def test_kev_watch_matches_a_new_entry_to_a_finding_filed_under_an_alias(
    inv, tmp_path, monkeypatch, capsys
):
    from vulnflow.__main__ import _kev_watch

    fake, _ = _alias_portfolio()
    catalog = {"vulnerabilities": [_kev_entry("CVE-2020-0001", "Microsoft", "Windows", "2020-01-01")]}
    t = FakeTransport(
        {
            "GET known_exploited_vulnerabilities.json": lambda m, u, h, b: Response(
                200, json.dumps(catalog).encode(), {}
            )
        }
    )
    monkeypatch.setattr("vulnflow.net.urllib_transport", t)
    monkeypatch.setenv("VULNFLOW_ENRICH_KEV", "1")
    for k in ("VULNFLOW_CHAT_WEBHOOK", "VULNFLOW_SOC_WEBHOOK", "VULNCHECK_API_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    dt = DependencyTrack("http://dt", "k", transport=fake)
    assert _kev_watch(inv, dt, tmp_path, False) == 0  # first run: records the catalog
    capsys.readouterr()
    catalog["vulnerabilities"].append(_kev_entry("CVE-2026-111497", "Google", "Brotli", "2026-12-04"))
    (tmp_path / "kev.json").unlink()  # the cache would hide the new catalog for an hour
    assert _kev_watch(inv, dt, tmp_path, True) == 0
    out = capsys.readouterr().out
    assert "CVE-2026-111497 Google Brotli (CISA KEV) -> findings in dev" in out, out


def test_kev_watch_new_source_is_recorded_quietly(inv, tmp_path):
    """Adding a VulnCheck token must not post its thousands of extra entries; a state file
    from before VulnCheck support counts as CISA's."""
    from vulnflow import kevwatch

    state = tmp_path / "kev-seen.json"
    state.write_text(json.dumps({"seen": ["CVE-2020-0001"]}))  # written by the old version
    index = {"CVE-2020-0001": _kev_entry("CVE-2020-0001", "Microsoft", "Windows", "2020-01-01")}
    vc = {
        "CVE-2026-0100": {
            **_kev_entry("CVE-2026-0100", "Citrix", "NetScaler", "2026-10-19"),
            "kevSource": "VulnCheck",
        }
    }
    soc: list[str] = []
    res = kevwatch.watch(inv, {**index, **vc}, state, lambda: [], None, soc.append)
    assert (res.baseline, res.baseline_sources, res.new, soc) == (1, ["VulnCheck"], [], [])
    assert kevwatch.load_seen(state) == ({"CVE-2020-0001", "CVE-2026-0100"}, {"CISA", "VulnCheck"})

    # from now on VulnCheck entries are posted, labelled; CISA too
    later = {
        **index,
        **vc,
        "CVE-2026-0101": {
            **_kev_entry("CVE-2026-0101", "Acme", "Widget", "2026-11-26"),
            "kevSource": "VulnCheck",
        },
        "CVE-2026-0102": {
            **_kev_entry("CVE-2026-0102", "Acme", "Gadget", "2026-11-27"),
            "kevSource": "CISA",
        },
    }
    res = kevwatch.watch(inv, later, state, lambda: [], None, soc.append)
    assert res.baseline == 0 and [(h.cve, h.source) for h in res.new] == [
        ("CVE-2026-0101", "VulnCheck"),
        ("CVE-2026-0102", "CISA"),
    ]
    (msg,) = soc
    assert "Widget bug (VulnCheck KEV, added 2026-11-26)" in msg and "Gadget bug (CISA KEV" in msg
    logged = [json.loads(x) for x in (tmp_path / kevwatch.LOG_FILE).read_text().splitlines()]
    assert [e["source"] for e in logged] == ["VulnCheck", "CISA"]
    # VulnCheck down for a run: CISA alone, nothing re-baselined or lost
    soc.clear()
    res = kevwatch.watch(
        inv,
        {k: v for k, v in later.items() if v.get("kevSource") != "VulnCheck"},
        state,
        lambda: [],
        None,
        soc.append,
    )
    assert not res.new and not res.baseline and not soc
    assert _kev_state(state)[1] == {"CISA", "VulnCheck"}


def test_only_new_kev_worse_or_followed_changes_notify(inv, tmp_path):
    """An old KEV CVE whose OpenCVE title comes and goes (two alerts on 2026-11-26 for
    CVE-2026-65400 and -86950, both in KEV since the summer) stays out of chat."""
    from vulnflow.receiver import format_chat

    def change(cid: str, *events: dict[str, Any], **cve: Any) -> dict[str, Any]:
        return {"cve": {"cve_id": cid, **cve}, "events": list(events)}

    title_gone = {"type": "title", "details": {"new": None, "old": "PAN-OS command injection"}}
    epss_up = {
        "type": "metrics",
        "details": {
            "added": {},
            "removed": {},
            "updated": {"epss": {"old": {"score": 0.02}, "new": {"score": 0.4}}},
        },
    }
    cpes = {"type": "cpes", "details": {"added": ["cpe:2.3:o:debian:debian_linux:13"], "removed": []}}
    subs = {"raw": ["paloaltonetworks"], "human": ["Paloaltonetworks"]}
    payload = {
        "project": "sysadm",
        "changes": [
            change("CVE-2024-3400", title_gone, cvss31=10.0, description="x", subscriptions=subs),
            change("CVE-2026-0001", epss_up, cvss31=4.3, description="Debian thing. More text."),
            change("CVE-2026-0003", cpes, cvss31=None, description="Followed one"),
            change("CVE-2026-0004", cpes, cvss31=None, description="Nobody follows this"),
        ],
    }
    e, _ = make_enricher(
        tmp_path, epss={"CVE-2026-0001": 0.4, "CVE-2026-0003": 0.5, "CVE-2026-0004": 0.5}
    )
    trackers = {
        "CVE-2026-0003": {"status": "analysis_in_progress"},
        "CVE-2026-0004": {"status": "resolved"},
    }
    asked: list[str] = []

    def get_cve(m, url, h, b):
        cid = url.rsplit("/", 1)[1]
        asked.append(cid)
        return Response(200, json.dumps({"cve_id": cid, "tracker": trackers.get(cid)}).encode(), {})

    t = FakeTransport({"GET /projects/sysadm/cves/": get_cve, "PATCH /projects/sysadm/cves/": {}})
    sent: list[str] = []
    pipe = Pipeline(
        inv,
        e,
        tmp_path / "a.jsonl",
        chat_sender=sent.append,
        opencve=OpenCVE("http://oc", "org", "t", transport=t),
        triage_max_tier=2,
    )
    alerts = {a.cve: a for a in pipe.handle(payload)}
    # the title churn on the KEV entry: P1, logged, not notified, OpenCVE not asked
    assert alerts["CVE-2024-3400"].tier == 1 and alerts["CVE-2024-3400"].notify == ""
    assert "CVE-2024-3400" not in asked
    assert alerts["CVE-2024-3400"].title == "Palo Alto Networks PAN-OS Command Injection Vulnerability"
    assert alerts["CVE-2024-3400"].products == ["Paloaltonetworks"]
    # EPSS 0.02 -> 0.4 moved it from P4 to P2: more serious
    assert (alerts["CVE-2026-0001"].tier, alerts["CVE-2026-0001"].notify) == (2, "worse")
    assert alerts["CVE-2026-0001"].title == "Debian thing"
    # a CPE change: notifies only for the CVE someone is analysing
    assert alerts["CVE-2026-0003"].notify == "followed" and alerts["CVE-2026-0004"].notify == ""
    (msg,) = sent
    assert "CVE-2024-3400" not in msg and "CVE-2026-0004" not in msg
    assert "- [P2 Attend] CVE-2026-0001: Debian thing\n  more serious (metrics), CVSS 4.3" in msg
    assert "- [P2 Attend] CVE-2026-0003: Followed one\n  followed (cpes)" in msg
    assert msg.endswith("(+2 other change(s) in the log)")
    # the write-back only marks what notified (0003 has a status already: left alone)
    patched = [c[1].rsplit("/", 1)[1] for c in t.calls if c[0] == "PATCH"]
    assert patched == ["CVE-2026-0001"]
    # every change is in the log, with why it notified (or "")
    logged = {
        json.loads(x)["cve"]: json.loads(x)["notify"]
        for x in (tmp_path / "a.jsonl").read_text().splitlines()
    }
    assert logged == {
        "CVE-2024-3400": "",
        "CVE-2026-0001": "worse",
        "CVE-2026-0003": "followed",
        "CVE-2026-0004": "",
    }
    # the daily report leaves the logged-only ones out (and keeps old lines without the key)
    from vulnflow.report import alerts_section

    lines = (tmp_path / "a.jsonl").read_text().splitlines()
    old = json.dumps(
        {
            "received_at": "2026-11-20T00:00:00",
            "team": "dev",
            "cve": "CVE-1",
            "tier": 1,
            "tier_name": "P1 Act",
        }
    )
    section, _ = alerts_section([*lines, old], "")
    text = section.text()
    assert "CVE-2026-0001" in text and "CVE-1" in text and "CVE-2024-3400" not in text
    assert format_chat([alerts["CVE-2024-3400"]], inv) is None


def test_http_receiver_auth_and_pipeline(inv, tmp_path):
    from http.server import ThreadingHTTPServer

    e, _ = make_enricher(tmp_path, epss={"CVE-2024-3400": 0.94})
    sent: list[str] = []
    pipe = Pipeline(inv, e, tmp_path / "alerts.jsonl", chat_sender=sent.append)
    token = "x" * 32
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(pipe, token))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:

        def post(tok, body):
            req = urllib.request.Request(
                f"{url}/opencve",
                data=body,
                method="POST",
                headers={"X-Vulnflow-Token": tok, "Content-Type": "application/json"},
            )
            try:
                with urllib.request.urlopen(req) as r:
                    return r.status
            except urllib.error.HTTPError as err:
                return err.code

        assert post("wrong", b"{}") == 401
        assert post(token, b"not json") == 400
        assert post(token, json.dumps(PAYLOAD).encode()) == 202
        for _ in range(50):
            if sent:
                break
            time.sleep(0.05)
        pipe.q.join()
        lines = (tmp_path / "alerts.jsonl").read_text().splitlines()
        assert len(lines) == 3 and json.loads(lines[0])["cve"] == "CVE-2024-3400"
        assert sent and "CVE-2024-3400" in sent[0]
        with urllib.request.urlopen(f"{url}/healthz") as r:
            body = json.loads(r.read())
        assert body == {"status": "ok"}  # without the token: no queue depth
        healthz = urllib.request.Request(f"{url}/healthz", headers={"X-Vulnflow-Token": token})
        with urllib.request.urlopen(healthz) as r:
            assert json.loads(r.read())["queued"] == 0
    finally:
        httpd.shutdown()


def test_handler_rejects_weak_token(inv, tmp_path):
    e, _ = make_enricher(tmp_path)
    pipe = Pipeline(inv, e, tmp_path / "a.jsonl")
    with pytest.raises(SystemExit):
        make_handler(pipe, "short")


# --------------------------------------------------------------------- API clients
def test_opencve_put_subscriptions_payload():
    t = FakeTransport({"PUT /subscriptions": {}})
    oc = OpenCVE("http://oc", "example corp", "opc_org.a.b", transport=t)
    oc.put_subscriptions("sysadm", ["fortinet"], {"apache": ["http_server"]})
    _, url, h, body = t.calls[0]
    assert url == ("http://oc/api/v2/organizations/example%20corp/projects/sysadm/subscriptions")
    assert h["Authorization"] == "Bearer opc_org.a.b"
    assert json.loads(body) == {"vendors": ["fortinet"], "products": {"apache": ["http_server"]}}


def test_dtrack_upload_and_paging():
    pages = {
        1: [
            {
                "uuid": f"u{i}",
                "name": f"p{i}",
                "version": "1",
                "active": True,
                "tags": [{"name": "team-dev"}],
            }
            for i in range(100)
        ],
        2: [{"uuid": "u100", "name": "p100", "version": "1", "active": False}],
    }

    def tag_route(m, url, h, b):
        page = int(url.split("pageNumber=")[1])
        return Response(200, json.dumps(pages[page]).encode(), {"X-Total-Count": "101"})

    t = FakeTransport(
        {"GET /api/v1/project/tag/team-dev": tag_route, "PUT /api/v1/bom": {"token": "tok-1"}}
    )
    dt = DependencyTrack("http://dt:8180", "odt_key", transport=t)
    projs = dt.projects_by_tag("team-dev")
    assert len(projs) == 101 and projs[-1].active is False
    assert dt.upload_bom("app", "1.0", b'{"bomFormat":"CycloneDX"}', ["team-dev"]) == "tok-1"
    body = json.loads(t.calls[-1][3])
    assert body["autoCreate"] is True and body["projectTags"] == [{"name": "team-dev"}]
    assert base64.b64decode(body["bom"]) == b'{"bomFormat":"CycloneDX"}'
    assert t.calls[-1][2]["X-Api-Key"] == "odt_key"


def test_dojo_reimport_multipart_and_product_type():
    t = FakeTransport(
        {
            "GET /product_types/": {"results": []},
            "POST /product_types/": {"id": 7},
            "POST /reimport-scan/": {"statistics": {"after": {"total": {"active": 3}}}},
        }
    )
    dd = DefectDojo("http://dd:8280", "k", transport=t)
    assert dd.ensure_product_type("Sysadmin") == 7
    dd.reimport(
        scan_type=DefectDojo.FPF_SCAN_TYPE,
        report=b"{}",
        filename="x.json",
        product_name="app",
        product_type="Sysadmin",
        engagement="Dependency-Track",
        tags=["team-sysadm", "source-dtrack"],
    )
    _, url, h, body = t.calls[-1]
    assert url == "http://dd:8280/api/v2/reimport-scan/"
    assert h["Authorization"] == "Token k" and h["Content-Type"].startswith("multipart/form-data")
    text = body.decode()
    assert "Dependency Track Finding Packaging Format (FPF) Export" in text
    assert text.count('name="tags"') == 2 and 'name="auto_create_context"' in text


# ---------------------------------------------------------------------------- jobs
def test_sync_inventory_dry_run_and_missing_project(inv):
    t = FakeTransport({"GET /projects/sysadm": {"name": "sysadm"}, "GET /api/v1/project/tag/": []})
    rep = sync_inventory(
        inv,
        opencve=OpenCVE("http://oc", "org", "t", transport=t),
        dtrack=DependencyTrack("http://dt", "k", transport=t),
        dojo=None,
        dry_run=True,
    )
    assert any("[dry-run] OpenCVE 'sysadm'" in d for d in rep.done)
    assert any("project 'dev' missing" in w for w in rep.warnings)
    assert not [c for c in t.calls if c[0] != "GET"]  # dry run writes nothing


def test_dt_to_dojo_routes_by_tag(inv):
    def tag_route(m, url, h, b):
        tag = url.split("/tag/")[1].split("?")[0]
        rows = [
            {
                "uuid": f"{tag}-1",
                "name": f"{tag}-app",
                "version": "2",
                "active": True,
                "tags": [
                    {"name": tag},
                    {"name": "host-h1"},
                    {"name": "kind-container"},
                    {"name": "x-y"},
                ],
            },
            # retired by prune: not exported, counted in one line instead of a WARN each
            {"uuid": f"{tag}-0", "name": f"{tag}-app", "version": "1", "active": False, "tags": []},
        ]
        return Response(200, json.dumps(rows).encode(), {"X-Total-Count": "2"})

    def dojo_findings(m, url, h, b):
        # sysadm's retired version 1 was deactivated without its findings being closed
        # (test 7); test 8 is the active version 2 of the same product
        rows = [{"test": 7}, {"test": 7}, {"test": 8}] if "product_name=team-sysadm-app&" in url else []
        assert "&active=true" in url
        return Response(200, json.dumps({"results": rows, "next": None}).encode(), {})

    t = FakeTransport(
        {
            "GET /api/v1/project/tag/": tag_route,
            "GET /export": {"version": "1.2", "findings": []},
            "POST /reimport-scan/": {},
            "GET /api/v2/findings/": dojo_findings,
            "GET /api/v2/tests/7/": {"title": "Dependency-Track 1"},
            "GET /api/v2/tests/8/": {"title": "Dependency-Track 2"},
        }
    )
    rep = dt_to_dojo(
        inv, DependencyTrack("http://dt", "k", transport=t), DefectDojo("http://dd", "k", transport=t)
    )
    n = len(inv.teams)  # one active and one retired project per team tag
    assert not rep.errors and not rep.warnings and len(rep.done) == n + 2
    assert rep.done[-1] == f"{n} inactive project(s) skipped (retired versions)"
    assert (
        "team-sysadm-app@1 -> Sysadmin: retired, closed 2 finding(s) left open in DefectDojo" in rep.done
    )
    posts = [c for c in t.calls if c[0] == "POST"]
    assert len(posts) == n + 1  # every active project, and the leftover close
    (closing,) = [p for p in posts if _multipart_fields(p[3])["test_title"] == ["Dependency-Track 1"]]
    assert b'"findings": []' in closing[3] and b"team-sysadm-app" in closing[3]
    sysadm = next(p for p in posts if b"team-sysadm-app" in p[3] and p is not closing)
    assert b"Sysadmin" in sysadm[3]
    fields = _multipart_fields(sysadm[3])
    assert fields["tags"] == ["team-sysadm", "source-dtrack", "host-h1", "kind-container"]  # not x-y
    assert fields["version"] == ["2"] and fields["apply_tags_to_findings"] == ["true"]
    assert fields["test_title"] == ["Dependency-Track 2"]


def _multipart_fields(body: bytes) -> dict[str, list[str]]:
    """name -> values of the plain (non-file) fields of a multipart body."""
    import re

    out: dict[str, list[str]] = {}
    for name, value in re.findall(rb'name="([^"]+)"\r\n\r\n(.*?)\r\n--', body, re.S):
        out.setdefault(name.decode(), []).append(value.decode())
    return out


def test_opencve_paths_match_schema():
    t = FakeTransport(
        {"GET /projects/sysadm": {"name": "sysadm"}, "POST /organizations/org/projects": {}}
    )
    oc = OpenCVE("http://oc", "org", "t", transport=t)
    assert oc.project_exists("sysadm")
    oc.create_project("dev", "Utveckling")
    assert t.calls[0][1] == "http://oc/api/v2/organizations/org/projects/sysadm"
    assert t.calls[1][1] == "http://oc/api/v2/organizations/org/projects"
    with pytest.raises(ValueError):
        oc.set_status("dev", "CVE-1", "fixed")


def test_triage_writeback_never_overwrites_human_status(inv, tmp_path):
    trackers = {"CVE-2024-3400": None, "CVE-2023-4966": {"status": "risk_accepted"}}

    def get_cve(m, url, h, b):
        cid = url.rsplit("/", 1)[1]
        return Response(200, json.dumps({"cve_id": cid, "tracker": trackers.get(cid)}).encode(), {})

    t = FakeTransport({"GET /projects/sysadm/cves/": get_cve, "PATCH /projects/sysadm/cves/": {}})
    e, _ = make_enricher(tmp_path)
    pipe = Pipeline(
        inv,
        e,
        tmp_path / "a.jsonl",
        opencve=OpenCVE("http://oc", "org", "t", transport=t),
        triage_max_tier=2,
    )
    payload = {
        "project": "sysadm",
        "changes": [
            {"cve": {"cve_id": c, "cvss31": 9.8}, "events": [{"type": "first_time"}]}
            for c in ("CVE-2024-3400", "CVE-2023-4966")
        ],
    }
    pipe.handle(payload)
    patches = [c for c in t.calls if c[0] == "PATCH"]
    assert len(patches) == 1 and patches[0][1].endswith("/CVE-2024-3400")
    assert json.loads(patches[0][3]) == {"status": "to_evaluate"}


# ------------------------------------------------------------ Dependency-Track bootstrap
# Dummy credentials for the fake servers, random per run (no literals for secret scanners)
TEST_PW = secrets.token_hex(8)
WRONG_PW = TEST_PW + "-wrong"


class FakeDT:
    """Stateful fake of the DT 5.x v1 auth/team endpoints used by bootstrap."""

    def __init__(self, password: str = "admin", force_change: bool = True):
        from urllib.parse import parse_qs

        self.parse_qs = parse_qs
        self.password, self.force = password, force_change
        self.teams: dict[str, dict] = {}
        self.keys: dict[str, str] = {}
        self.issued = 0  # key counter (keys of deleted teams must not come back)
        self.calls: list[tuple[str, str]] = []
        # DT 5.2.2 stores the factory default on startup; None = nothing stored (404)
        self.osv: dict | None = {
            "enabled": False,
            "aliasSyncEnabled": False,
            "incrementalMirroringEnabled": True,
            "dataUrl": "https://storage.googleapis.com/osv-vulnerabilities",
            "ecosystems": ["Go", "Maven", "npm", "NuGet", "PyPI"],
        }
        # DT 5.2.2 seeds telemetry/submission.enabled from default-enabled (true)
        self.props: dict[tuple[str, str], str] = {
            ("telemetry", "submission.enabled"): "true",
            ("access-management", "acl.enabled"): "false",
        }
        self.projects: list[dict] = []  # {"uuid", "name", "version"}
        self.acl: set[tuple[str, str]] = set()  # (team uuid, project uuid)
        self.prop_posts: list[dict] = []
        self.mirror_runs: list[dict] = []  # OSV config each triggered mirror run started with
        self.run_status: list[str] = []  # what GET .../mirror-runs/latest answers, in turn

    def form(self, body):
        return {k: v[0] for k, v in self.parse_qs(body.decode()).items()}

    def __call__(self, method, url, headers, body, timeout):
        path = url.split("://", 1)[1].split("/", 1)[1].split("?")[0]
        self.calls.append((method, path))

        def ok(obj, status=200):
            return Response(status, json.dumps(obj).encode(), {})

        if path == "api/version":
            return ok({"version": "5.2.1"})
        if path in ("api/v1/user/login", "api/v1/user/forceChangePassword"):
            # JAX-RS @Produces(TEXT_PLAIN): an Accept that excludes text/plain gets 406
            accept = headers.get("Accept", "*/*")
            if not any(
                a.strip().split(";")[0] in ("text/plain", "text/*", "*/*") for a in accept.split(",")
            ):
                return Response(406, b"", {})
        if path == "api/v1/user/login":
            f = self.form(body)
            if f["password"] != self.password:
                return Response(401, b"INVALID_CREDENTIALS", {})
            if self.force:
                return Response(401, b"FORCE_PASSWORD_CHANGE", {})
            return Response(200, b"jwt-token", {})
        if path == "api/v1/user/forceChangePassword":
            f = self.form(body)
            if f["password"] != self.password or not self.force:
                return Response(401, b"INVALID_CREDENTIALS", {})
            self.password, self.force = f["newPassword"], False
            return Response(200, b"", {})
        if path == "api/v1/team/self":
            key_team = self.keys.get(headers.get("X-Api-Key", ""))
            return ok(self.teams[key_team]) if key_team else Response(401, b"", {})
        assert headers.get("Authorization") == "Bearer jwt-token", path
        if path == "api/v1/team" and method == "GET":
            return ok(list(self.teams.values()))
        if path == "api/v1/project" and method == "GET":
            return ok(self.projects)
        if path.startswith("api/v1/acl/team/") and method == "GET":
            uuid = path.rsplit("/", 1)[1]
            return ok([p for p in self.projects if (uuid, p["uuid"]) in self.acl])
        if path == "api/v1/acl/mapping" and method == "PUT":
            req = json.loads(body)
            if not any(t["uuid"] == req["team"] for t in self.teams.values()):
                return Response(404, b"", {})
            if (req["team"], req["project"]) in self.acl:
                return Response(409, b"", {})
            self.acl.add((req["team"], req["project"]))
            return ok({})
        if path == "api/v1/team" and method == "DELETE":
            uuid = json.loads(body)["uuid"]
            name = next((n for n, t in self.teams.items() if t["uuid"] == uuid), None)
            if name is None:
                return Response(404, b"", {})
            del self.teams[name]
            self.keys = {k: v for k, v in self.keys.items() if v != name}
            return Response(204, b"", {})
        if path == "api/v1/team" and method == "PUT":
            name = json.loads(body)["name"]
            self.teams[name] = {"uuid": f"uuid-{name}", "name": name, "permissions": []}
            return ok(self.teams[name], 201)
        if path.startswith("api/v1/permission/"):
            _, _, _, perm, _, uuid = path.split("/")
            team = next(t for t in self.teams.values() if t["uuid"] == uuid)
            if {"name": perm} in team["permissions"]:
                return Response(304, b"", {})
            team["permissions"].append({"name": perm})
            return ok(team)
        if path.endswith("/key") and method == "PUT":
            uuid = path.split("/")[3]
            name = next(n for n, t in self.teams.items() if t["uuid"] == uuid)
            self.issued += 1
            key = f"odt_{self.issued:08d}_secret"
            self.keys[key] = name
            return ok({"key": key, "publicId": key[4:12]}, 201)
        if path == "api/v2/extension-points/vuln-data-source/extensions/osv/config":
            if method == "GET":
                return ok({"config": self.osv}) if self.osv is not None else Response(404, b"", {})
            if method == "PUT":
                # 5.2.2 answers this PUT only as application/problem+json (seen live): an
                # Accept of just application/json gets 406 before anything is stored
                accept = headers.get("Accept", "*/*")
                if not any(a in accept for a in ("application/problem+json", "*/*")):
                    return Response(406, b'{"title":"Not Acceptable","status":406}', {})
                cfg = json.loads(body)["config"]
                if cfg == self.osv:
                    return Response(304, b"", {})
                self.osv = cfg
                return Response(204, b"", {})
        if path == "api/v1/configProperty" and method == "GET":
            return ok(
                [
                    {"groupName": g, "propertyName": n, "propertyValue": v, "propertyType": "BOOLEAN"}
                    for (g, n), v in self.props.items()
                ]
            )
        if path == "api/v1/configProperty" and method == "POST":
            req = json.loads(body)
            self.prop_posts.append(req)
            prop = (req["groupName"], req["propertyName"])
            if prop not in self.props:
                return Response(404, b"The config property could not be found.", {})
            self.props[prop] = req["propertyValue"]
            return ok({**req, "propertyType": "BOOLEAN"})
        if path == "api/v2/vuln-data-sources/osv/mirror-runs" and method == "POST":
            # a run reads the config it starts with: was it a full one?
            self.mirror_runs.append(dict(self.osv or {}))
            return Response(202, b"", {})
        if path == "api/v2/vuln-data-sources/osv/mirror-runs/latest" and method == "GET":
            status = self.run_status.pop(0) if self.run_status else "COMPLETED"
            return ok({"status": status})
        return Response(404, b"", {})


def test_dt_bootstrap_fresh_install_then_idempotent():
    from vulnflow.bootstrap import DT_TEAM_PERMISSIONS, bootstrap_dtrack

    dt = FakeDT()
    r1 = bootstrap_dtrack("http://dt:8180", admin_password=TEST_PW, transport=dt)
    assert r1.changed_admin_password and r1.created_team and r1.api_key.startswith("odt_")
    assert dt.password == TEST_PW
    assert {p["name"] for p in dt.teams["vulnflow"]["permissions"]} == set(DT_TEAM_PERMISSIONS)
    assert r1.osv.startswith("updated")
    assert dt.osv is not None and dt.osv["enabled"] is True and dt.osv["aliasSyncEnabled"] is True
    assert dt.mirror_runs == []  # OSV was off: its first mirror reads everything anyway
    assert dt.osv["ecosystems"] == ["Go", "Maven", "npm", "NuGet", "PyPI", "Debian"]
    assert dt.osv["dataUrl"] == "https://storage.googleapis.com/osv-vulnerabilities"

    r2 = bootstrap_dtrack(
        "http://dt:8180", admin_password=TEST_PW, existing_key=r1.api_key, transport=dt
    )
    assert not (r2.changed_admin_password or r2.created_team) and r2.api_key == ""
    assert len(dt.keys) == 1  # no new key minted when the old one still works
    assert r2.osv == "unchanged"
    assert ("PUT", "api/v2/extension-points/vuln-data-source/extensions/osv/config") not in (
        dt.calls[dt.calls.index(("GET", "api/version"), 1) :]
    )
    # telemetry is off by default: turned off once, then left alone
    assert r1.telemetry == "turned off" and r2.telemetry == "off"
    assert dt.prop_posts == [
        {"groupName": "telemetry", "propertyName": "submission.enabled", "propertyValue": "false"}
    ]


def test_dt_set_telemetry_on_off_and_never_raises():
    from vulnflow.bootstrap import dt_set_telemetry
    from vulnflow.net import Http

    dt = FakeDT(password=TEST_PW, force_change=False)
    http = Http("http://dt", headers={"Authorization": "Bearer jwt-token"}, transport=dt)
    assert dt_set_telemetry(http, enabled=False) == "turned off"
    assert dt.props[("telemetry", "submission.enabled")] == "false"
    assert dt_set_telemetry(http, enabled=False) == "off"
    assert dt_set_telemetry(http, enabled=True) == "turned on"
    assert dt.prop_posts[-1] == {
        "groupName": "telemetry",
        "propertyName": "submission.enabled",
        "propertyValue": "true",
    }
    assert dt_set_telemetry(http, enabled=True) == "on" and len(dt.prop_posts) == 2

    dt.props.clear()
    assert dt_set_telemetry(http, enabled=False).startswith("failed: no telemetry/submission")

    def broken(method, url, headers, body, timeout):
        return Response(403, b"forbidden", {})

    denied = Http("http://dt", transport=broken, retries=0)
    assert dt_set_telemetry(denied, enabled=False) == "failed: GET config properties HTTP 403"


def test_dt_enable_osv_keeps_operator_choices_and_never_raises():
    from vulnflow.bootstrap import dt_enable_osv
    from vulnflow.net import Http

    dt = FakeDT(password=TEST_PW, force_change=False)
    http = Http("http://dt", headers={"Authorization": "Bearer jwt-token"}, transport=dt)
    dt.osv = {"enabled": True, "ecosystems": ["Debian", "Alpine"], "dataUrl": "https://mirror/osv"}
    dt.run_status = ["PENDING", "RUNNING", "COMPLETED"]
    naps: list[float] = []
    msg = dt_enable_osv(http, ["Debian", "PyPI"], sleep=naps.append)
    assert msg == "updated: enabled, alias sync, ecosystems Debian, Alpine, PyPI; full mirror completed"
    assert dt.osv == {
        "enabled": True,
        "aliasSyncEnabled": True,
        "ecosystems": ["Debian", "Alpine", "PyPI"],  # added, nothing removed
        "dataUrl": "https://mirror/osv",  # operator's mirror kept
    }
    # alias sync turned on for a source that had mirrored: one full run, then the
    # operator's (here: DT's default) incremental setting is back
    assert [r["incrementalMirroringEnabled"] for r in dt.mirror_runs] == [False]
    assert dt.mirror_runs[0]["aliasSyncEnabled"] is True and len(naps) == 3
    assert dt_enable_osv(http, ["Debian"], sleep=naps.append) == "unchanged"
    assert len(dt.mirror_runs) == 1  # done once

    dt.osv = {**dt.osv, "aliasSyncEnabled": False, "incrementalMirroringEnabled": True}
    dt.run_status = ["RUNNING"] * 1000  # never finishes: give up, incremental back on
    msg = dt_enable_osv(http, ["Debian"], sleep=lambda s: None)
    assert msg.endswith("full mirror running after 910s")
    assert dt.osv["incrementalMirroringEnabled"] is True and dt.osv["aliasSyncEnabled"] is True
    assert dt_enable_osv(http, []) == "skipped"
    dt.osv = None  # nothing stored yet: start from DT's defaults
    assert dt_enable_osv(http, ["Debian"]).startswith("updated")
    assert dt.osv is not None and dt.osv["ecosystems"][-1] == "Debian"

    def broken(method, url, headers, body, timeout):
        return Response(403, b"forbidden", {})

    denied = Http("http://dt", transport=broken, retries=0)
    assert dt_enable_osv(denied, ["Debian"]).startswith("failed: GET OSV config HTTP 403")


def test_dt_bootstrap_replaces_dead_key_and_reports_wrong_password():
    from vulnflow.bootstrap import BootstrapError, bootstrap_dtrack

    dt = FakeDT(password=TEST_PW, force_change=False)
    r = bootstrap_dtrack("http://dt", admin_password=TEST_PW, existing_key="odt_stale", transport=dt)
    assert r.api_key and r.api_key != "odt_stale"
    with pytest.raises(BootstrapError, match="DT_ADMIN_PASSWORD"):
        bootstrap_dtrack("http://dt", admin_password=WRONG_PW, transport=dt)


def test_set_env_values_keeps_layout(tmp_path):
    from vulnflow.bootstrap import set_env_values

    p = tmp_path / ".env"
    p.write_text("# c\nDT_API_KEY=\nDT_URL=http://x\n# DT_API_KEY=commented\n")
    set_env_values(p, {"DT_API_KEY": "odt_k", "DT_ADMIN_PASSWORD": "pw"})
    assert p.read_text() == (
        "# c\nDT_API_KEY=odt_k\nDT_URL=http://x\n# DT_API_KEY=commented\nDT_ADMIN_PASSWORD=pw\n"
    )
    assert p.stat().st_mode & 0o777 == 0o600
    with pytest.raises(ValueError):
        set_env_values(p, {"X": "a\nEVIL=1"})


@pytest.mark.parametrize(
    "val",
    ["a\rb", "x$(id)", "x`id`", "a;id", "a b", "a'b", 'a"b', "a|b", "a&b", "a\\b", "~x", "a:~x"],
)
def test_set_env_values_refuses_shell_syntax(tmp_path, val):
    from vulnflow.bootstrap import set_env_values

    p = tmp_path / ".env"
    p.write_text("A=1\n")
    with pytest.raises(ValueError) as e:
        set_env_values(p, {"DT_API_KEY": val})
    assert val not in str(e.value)  # a refused value may be a secret: never echoed
    assert p.read_text() == "A=1\n"


def test_set_env_values_takes_real_values(tmp_path):
    import secrets as _secrets

    from vulnflow.bootstrap import set_env_values

    vals = {
        "DT_API_KEY": "odt_" + _secrets.token_urlsafe(24),
        "DD_API_KEY": _secrets.token_hex(20),
        "VULNFLOW_CHAT_WEBHOOK": "http://mattermost:8065/hooks/" + _secrets.token_hex(13),
        "DD_CSRF_TRUSTED_ORIGINS": "https://h.ts.net,https://h.ts.net:8443",
        "AIRFLOW_KEY": "aB-_" + _secrets.token_hex(4) + "=",
        "EMPTY": "",
    }
    p = tmp_path / ".env"
    set_env_values(p, vals)
    assert p.read_text().splitlines() == [f"{k}={v}" for k, v in vals.items()]


def test_env_set_cli_refuses_without_echo(tmp_path, monkeypatch, capsys):
    import io

    from vulnflow.__main__ import main

    p = tmp_path / ".env"
    p.write_text("A=1\n")
    monkeypatch.setattr("sys.stdin", io.StringIO("DT_API_KEY=k$(id)\n"))
    assert main(["--env-file", str(p), "env-set"]) == 2
    assert "$(id)" not in capsys.readouterr().err
    assert p.read_text() == "A=1\n"


def test_sync_env_adds_new_keys_in_place_and_keeps_values(tmp_path, capsys):
    from vulnflow.__main__ import main
    from vulnflow.bootstrap import sync_env

    example = tmp_path / ".env.example"
    example.write_text(
        "# Keys are sorted within each section.\n"
        "\n"
        "# ---- Dependency-Track ----\n"
        "DT_API_KEY=\n"
        "# OSV ecosystems\n"
        "DT_OSV_ECOSYSTEMS=Debian,PyPI\n"
        "# Telemetry: off unless true\n"
        "# (second comment line)\n"
        "DT_TELEMETRY=false\n"
        "DT_URL=http://localhost:8180\n"
        "\n"
        "# ---- Receiver ----\n"
        "CIRCL_URL=https://vulnerability.circl.lu\n"
        "# VulnCheck KEV token\n"
        "VULNCHECK_API_TOKEN=\n"
        "# DT_COMMENTED=not a key\n"
    )
    key = secrets.token_hex(8)
    env = tmp_path / ".env"
    env.write_text(
        "# ---- Dependency-Track ----\n"
        f"DT_API_KEY={key}\n"
        "DT_OSV_ECOSYSTEMS=Debian\n"  # the operator's value: kept
        "DT_URL=http://dt:8180\n"
        "OLD_SETTING=1\n"
        "VULNFLOW_CHAT_WEBHOOK_DEBIAN=http://mm/hooks/x\n"  # mm-bootstrap's: not unknown
    )
    env.chmod(0o644)
    before = env.read_text()
    assert sync_env(example, env, dry_run=True) == (
        ["DT_TELEMETRY", "CIRCL_URL", "VULNCHECK_API_TOKEN"],
        ["OLD_SETTING"],
    )
    assert env.read_text() == before

    added, unknown = sync_env(example, env)
    assert added == ["DT_TELEMETRY", "CIRCL_URL", "VULNCHECK_API_TOKEN"] and unknown == ["OLD_SETTING"]
    assert env.read_text() == (
        "# ---- Dependency-Track ----\n"
        f"DT_API_KEY={key}\n"
        "DT_OSV_ECOSYSTEMS=Debian\n"
        "# Telemetry: off unless true\n"
        "# (second comment line)\n"
        "DT_TELEMETRY=false\n"  # after the key before it in the example, with its comments
        "DT_URL=http://dt:8180\n"
        "\n"  # a new section keeps its blank line and header
        "# ---- Receiver ----\n"
        "CIRCL_URL=https://vulnerability.circl.lu\n"
        "# VulnCheck KEV token\n"
        "VULNCHECK_API_TOKEN=\n"
        "OLD_SETTING=1\n"  # not in the example: left where it was, after the new keys
        "VULNFLOW_CHAT_WEBHOOK_DEBIAN=http://mm/hooks/x\n"
    )
    assert env.stat().st_mode & 0o777 == 0o600
    assert sync_env(example, env) == ([], ["OLD_SETTING"])  # rerun: nothing to add

    assert main(["--env-file", str(env), "env-sync", "--example", str(example)]) == 0
    out = capsys.readouterr().out
    assert out.count("\n") == 1 and "OLD_SETTING is in" in out and key not in out
    env.write_text(env.read_text().replace("OLD_SETTING=1\n", ""))
    assert main(["--env-file", str(env), "env-sync", "--example", str(example)]) == 0
    assert capsys.readouterr().out == ""  # nothing to do: silent
    assert main(["--env-file", str(env), "env-sync", "--example", str(tmp_path / "nope")]) == 2


def test_version_is_the_same_everywhere():
    import tomllib

    import vulnflow

    root = Path(__file__).resolve().parent.parent
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    lock = tomllib.loads((root / "uv.lock").read_text(encoding="utf-8"))
    locked = next(p["version"] for p in lock["package"] if p["name"] == "vulnflow")
    assert project["version"] == vulnflow.__version__ == locked
    assert re.fullmatch(r"20\d\d\.(1[0-2]|[1-9])\.\d+", locked)


def test_env_example_has_every_key_the_tailscale_setup_writes():
    """Otherwise env-sync reports vulnflow's own keys as unknown on a working server."""
    from vulnflow.bootstrap import _env_key

    root = Path(__file__).resolve().parent.parent
    script = (root / "vulnflow.sh").read_text(encoding="utf-8")
    body = script.split("\nts_env_values() {", 1)[1].split("\n}\n", 1)[0]
    written = set(re.findall(r'"([A-Z][A-Z0-9_]+)=', body))
    example = (root / ".env.example").read_text(encoding="utf-8").splitlines()
    assert "DT_PUBLIC_UI_URL" in written
    assert written <= {_env_key(line) for line in example}


def test_dd_bootstrap_waits_for_admin_then_returns_token():
    from vulnflow.bootstrap import bootstrap_defectdojo

    attempts = {"n": 0}

    def token_route(m, url, h, b):
        attempts["n"] += 1
        body = json.loads(b)
        if attempts["n"] < 3:  # initializer hasn't created the admin yet
            return Response(400, b'{"non_field_errors":["Unable to log in"]}', {})
        assert body == {"username": "admin", "password": "pw"}
        return Response(200, b'{"token": "dd-tok"}', {})

    def types_route(m, url, h, b):
        ok = h.get("Authorization") == "Token dd-tok"
        return Response(200 if ok else 401, b'{"results": []}', {})

    t = FakeTransport(
        {
            "GET /login": Response(200, b"", {}),
            "POST /api/v2/api-token-auth/": token_route,
            "GET /api/v2/product_types/": types_route,
        }
    )
    key = bootstrap_defectdojo(
        "http://dd:8280",
        admin_user="admin",
        admin_password="pw",
        existing_key="stale",
        transport=t,
        interval=0,
    )
    assert key == "dd-tok" and attempts["n"] == 3
    assert (
        bootstrap_defectdojo(
            "http://dd:8280",
            admin_user="admin",
            admin_password="pw",
            existing_key="dd-tok",
            transport=t,
            interval=0,
        )
        == ""
    )


def test_dd_bootstrap_gives_up_with_hint():
    from vulnflow.bootstrap import BootstrapError, bootstrap_defectdojo

    t = FakeTransport(
        {"GET /login": Response(200, b"", {}), "POST /api/v2/api-token-auth/": Response(400, b"{}", {})}
    )
    with pytest.raises(BootstrapError, match="DD_ADMIN_PASSWORD"):
        bootstrap_defectdojo(
            "http://dd", admin_user="admin", admin_password="x", transport=t, wait_timeout=0, interval=0
        )


def test_opencve_webhook_input_is_a_python_assignment(inv):
    from vulnflow.__main__ import opencve_webhook_input

    token = secrets.token_hex(16)
    line = opencve_webhook_input(inv, "http://vulnflow-receiver:8380/opencve", token, "org")
    assert line.startswith("VF = ") and "\n" not in line
    ns: dict[str, Any] = {}
    exec(line, ns)  # noqa: S102 - our own line, run as manage.py shell would
    vf = ns["VF"]
    assert vf["org"] == "org" and vf["name"] == "vulnflow"
    assert vf["projects"] == sorted({t.opencve_project for t in inv.teams.values()})
    assert vf["url"] == "http://vulnflow-receiver:8380/opencve"
    assert vf["headers"] == {"X-Vulnflow-Token": token}


def _run_bootstrap_webhooks(monkeypatch, vf, store):
    """Execute stacks/opencve/bootstrap_webhooks.py against minimal fake Django models."""
    import contextlib
    import sys
    import types
    import uuid

    class Obj:
        def __init__(self, **kw):
            self.id = uuid.uuid4()
            self.__dict__.update(kw)

        def save(self):
            store["saved"].append(self)

    class Manager:
        def __init__(self, kind):
            self.kind = kind

        def _match(self, kw):
            return [o for o in store[self.kind] if all(getattr(o, k) == v for k, v in kw.items())]

        def get(self, **kw):
            (o,) = self._match(kw)
            return o

        def filter(self, **kw):
            found = self._match(kw)
            return types.SimpleNamespace(first=lambda: found[0] if found else None)

        def get_or_create(self, defaults=None, **kw):
            found = self._match(kw)
            if found:
                return found[0], False
            o = Obj(**kw, **(defaults or {}))
            store[self.kind].append(o)
            return o, True

    def model(kind, **attrs):
        return type(kind, (), {"objects": Manager(kind), **attrs})

    db = types.ModuleType("django.db")
    db.transaction = types.SimpleNamespace(atomic=contextlib.nullcontext)  # type: ignore[attr-defined]
    orgs = types.ModuleType("organizations.models")
    orgs.Organization = model("org")  # type: ignore[attr-defined]
    projects = types.ModuleType("projects.models")
    projects.Project = model("project")  # type: ignore[attr-defined]
    projects.Notification = model("notification")  # type: ignore[attr-defined]
    projects.Automation = model("automation", TRIGGER_ALERT="alert")  # type: ignore[attr-defined]
    for name, mod in {
        "django": types.ModuleType("django"),
        "django.db": db,
        "organizations": types.ModuleType("organizations"),
        "organizations.models": orgs,
        "projects": types.ModuleType("projects"),
        "projects.models": projects,
    }.items():
        monkeypatch.setitem(sys.modules, name, mod)

    import io
    from contextlib import redirect_stdout

    script = (ROOT / "stacks" / "opencve" / "bootstrap_webhooks.py").read_text()
    out = io.StringIO()
    with redirect_stdout(out):
        exec(compile(script, "bootstrap_webhooks.py", "exec"), {"VF": vf})  # noqa: S102 - our own script
    return out.getvalue().split()


def test_opencve_bootstrap_webhooks_script_creates_then_updates(monkeypatch):
    import types

    org = types.SimpleNamespace(name="org")
    dev = types.SimpleNamespace(organization=org, name="dev")
    store: dict[str, list] = {
        "org": [org],
        "project": [dev],
        "notification": [],
        "automation": [],
        "saved": [],
    }
    vf = {
        "org": "org",
        "projects": ["dev", "gone"],
        "name": "vulnflow",
        "url": "http://r:8380/opencve",
        "headers": {"X-Vulnflow-Token": "a"},
    }

    out = _run_bootstrap_webhooks(monkeypatch, vf, store)
    assert out == ["WEBHOOK", "dev", "created", "MISSING", "gone"]
    (n,), (a,) = store["notification"], store["automation"]
    assert (n.project, n.name, n.type, n.is_enabled) == (dev, "vulnflow", "webhook", True)
    assert n.configuration == {
        "extras": {"url": "http://r:8380/opencve", "headers": {"X-Vulnflow-Token": "a"}}
    }
    assert (a.project, a.name, a.trigger_type, a.is_enabled) == (dev, "vulnflow", "alert", True)
    assert a.configuration["conditions"] == {"operator": "AND", "children": []}
    assert a.configuration["actions"] == [{"type": "send_notification", "value": str(n.id)}]
    assert "cve_enters_project" in a.configuration["triggers"]
    assert len(a.configuration["triggers"]) == 12

    # Rerun with a rotated token: same objects, updated in place
    vf["headers"] = {"X-Vulnflow-Token": "b"}
    out = _run_bootstrap_webhooks(monkeypatch, vf, store)
    assert out == ["WEBHOOK", "dev", "updated", "MISSING", "gone"]
    assert len(store["notification"]) == 1 and len(store["automation"]) == 1
    assert store["notification"][0].configuration["extras"]["headers"] == {"X-Vulnflow-Token": "b"}
    assert store["automation"][0].configuration["actions"][0]["value"] == str(n.id)


def test_env_set_cli_reads_stdin(tmp_path, monkeypatch):
    import io

    from vulnflow.__main__ import main

    env_file = tmp_path / ".env"
    env_file.write_text("A=1\nOPENCVE_TOKEN=\n")
    monkeypatch.setattr("sys.stdin", io.StringIO("OPENCVE_TOKEN=opc_org.a.b=c\n"))
    assert main(["--env-file", str(env_file), "env-set"]) == 0
    assert env_file.read_text() == "A=1\nOPENCVE_TOKEN=opc_org.a.b=c\n"


# ------------------------------------------------------- own machines (push agents)
TEAMS_TOML = """
[teams.sysadm]
dtrack_tag = "team-sysadm"
[teams.users]
dtrack_tag = "team-users"
[teams.dev]
dtrack_tag = "team-dev"
"""

MACHINES_TOML = """
[groups.servers]
team = "sysadm"
scans = ["system", "containers"]
hosts = ["web1", "db1"]

[groups.laptops]
team = "users"
kind = "macos"
hosts = ["mbp"]

[hosts.db1]
scans = ["system"]
version = "pinned-1"

[hosts.lone]
team = "dev"
kind = "linux"

[code.myapp]
host = "web1"
path = "/srv/myapp"

[cpe_map]
ripgrep = "burntsushi:ripgrep"
"""


def load_estate(tmp_path, text: str = MACHINES_TOML):
    inv_file = tmp_path / "inv.toml"
    inv_file.write_text(TEAMS_TOML, encoding="utf-8")
    inv = load_inventory(inv_file)
    f = tmp_path / "machines.toml"
    f.write_text(text, encoding="utf-8")
    return inv, load_machines(f, inv.teams)


def test_machines_subscriptions_merge_into_teams(tmp_path):
    from vulnflow.config import add_subscriptions

    text = (
        MACHINES_TOML
        + """
[subscriptions.sysadm]
vendors = ["nginx"]
[subscriptions.sysadm.products]
openbsd = ["openssh"]
linux = ["linux_kernel"]
"""
    )
    inv_file = tmp_path / "inv.toml"
    inv_file.write_text(TEAMS_TOML + '[teams.sysadm.opencve.products]\nlinux = ["linux_kernel"]\n')
    inv = load_inventory(inv_file)
    (tmp_path / "m.toml").write_text(text, encoding="utf-8")
    add_subscriptions(inv, load_machines(tmp_path / "m.toml", inv.teams))
    assert inv.teams["sysadm"].vendors == ["nginx"]
    assert inv.teams["sysadm"].products == {"linux": ["linux_kernel"], "openbsd": ["openssh"]}
    assert inv.teams["dev"].vendors == []

    for bad in ('[subscriptions.nope]\nvendors = ["x"]', '[subscriptions.dev]\nvendors = ["Bad Name"]'):
        (tmp_path / "m.toml").write_text(MACHINES_TOML + bad, encoding="utf-8")
        with pytest.raises(SystemExit):
            load_machines(tmp_path / "m.toml", inv.teams)


def test_patched_findings_lists_only_recorded_fixes(inv):
    from vulnflow.patches import patched_findings

    def finding(vid, src="GITHUB", suppressed=False):
        return {
            "component": {"name": "requests", "version": "2.0.0"},
            "vulnerability": {"source": src, "vulnId": vid, "severity": "HIGH"},
            "analysis": {"isSuppressed": suppressed},
        }

    vulns = {
        "GHSA-fixed": {"patchedVersions": "2.31.0"},
        "CVE-2024-1": {"patchedVersions": ""},
        "GHSA-supp": {"patchedVersions": "9.9"},
    }

    def route(m, url, h, b):
        if "/project/tag/team-dev" in url:
            return Response(
                200, json.dumps([{"uuid": "p1", "name": "app", "active": True}]).encode(), {}
            )
        if "/project/tag/" in url:
            return Response(200, b"[]", {})
        if "/finding/project/p1" in url:
            body = [
                finding("GHSA-fixed"),
                finding("CVE-2024-1", "NVD"),
                finding("GHSA-supp", suppressed=True),
            ]
            return Response(200, json.dumps(body).encode(), {})
        vid = url.split("/vuln/")[1]
        return Response(200, json.dumps(vulns[vid]).encode(), {})

    t = FakeTransport({"GET /api/v1/": route})
    dt = DependencyTrack("http://dt", "k", transport=t)
    rows, unknown, _, _, _, errors = patched_findings(inv, dt)
    assert errors == []
    assert [(r.team, r.project, r.vuln_id, r.patched) for r in rows] == [
        ("dev", "app", "GHSA-fixed", "2.31.0")
    ]
    assert unknown == 1  # the NVD one; the suppressed finding is skipped entirely
    urls = [c[1] for c in t.calls]
    assert "http://dt/api/v1/finding/project/p1?pageSize=100&pageNumber=1" in urls
    assert "http://dt/api/v1/vulnerability/source/GITHUB/vuln/GHSA-fixed" in urls
    assert not any("GHSA-supp" in u for u in urls)


def test_patched_findings_osv_fallback_is_opt_in(inv):
    from vulnflow.clients import OSV
    from vulnflow.patches import patched_findings

    purl = "pkg:pypi/requests@2.0.0?distro=x"
    finding = {
        "component": {"name": "requests", "version": "2.0.0", "purl": purl},
        "vulnerability": {"source": "NVD", "vulnId": "CVE-2024-1", "severity": "HIGH"},
        "analysis": {},
    }
    osv_vulns = [
        {"id": "GHSA-other", "aliases": ["CVE-2099-9"], "affected": []},
        {
            "id": "GHSA-xxxx",
            "aliases": ["CVE-2024-1"],
            "affected": [
                {
                    "package": {"name": "other", "ecosystem": "PyPI"},
                    "ranges": [{"events": [{"introduced": "0"}, {"fixed": "9.9"}]}],
                },
                {
                    "package": {"name": "requests", "ecosystem": "PyPI"},
                    "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.31.0"}]}],
                },
            ],
        },
    ]

    def dt_route(m, url, h, b):
        if "/project/tag/team-dev" in url:
            proj = [{"uuid": "p1", "name": "app", "active": True}]
            return Response(200, json.dumps(proj).encode(), {})
        if "/project/tag/" in url:
            return Response(200, b"[]", {})
        if "/finding/project/p1" in url:
            return Response(200, json.dumps([finding]).encode(), {})
        return Response(200, json.dumps({"patchedVersions": ""}).encode(), {})

    dt = DependencyTrack("http://dt", "k", transport=FakeTransport({"GET /api/v1/": dt_route}))

    rows, unknown, _, _, _, _ = patched_findings(inv, dt)  # default: nothing leaves the machine
    assert rows == [] and unknown == 1

    osv_t = FakeTransport({"POST /v1/query": {"vulns": osv_vulns}})
    rows, unknown, _, _, _, errors = patched_findings(
        inv, dt, osv=OSV("https://osv.test", transport=osv_t)
    )
    assert errors == [] and unknown == 0
    assert [(r.vuln_id, r.patched, r.via) for r in rows] == [("CVE-2024-1", "2.31.0", "osv")]
    method, url, _, body = osv_t.calls[0]
    assert (method, url) == ("POST", "https://osv.test/v1/query")
    assert json.loads(body) == {"package": {"purl": "pkg:pypi/requests@2.0.0"}}  # qualifiers dropped


def test_bulk_downloads_have_room_above_the_default_response_cap(tmp_path):
    """Debian's tracker export is ~100 MB and NVD's yearly feeds ~26 MB gzipped (2026-12):
    both set their own max_bytes, since the default cap is below the tracker's size."""
    from vulnflow.debian import MAX_TRACKER_BYTES, DebianTracker
    from vulnflow.disputed import MAX_FEED_BYTES, NvdFeeds
    from vulnflow.net import MAX_RESPONSE_BYTES

    mb = 1024 * 1024
    assert MAX_RESPONSE_BYTES < 100 * mb
    assert MAX_TRACKER_BYTES >= 200 * mb and MAX_FEED_BYTES >= 100 * mb
    assert DebianTracker(tmp_path).http.max_bytes == MAX_TRACKER_BYTES
    assert NvdFeeds(tmp_path).http.max_bytes == MAX_FEED_BYTES


def test_debian_tracker_matches_on_cve_source_package_and_release(inv, tmp_path):
    from vulnflow.debian import DebianTracker, debian_findings, parse_deb_purl

    assert parse_deb_purl("pkg:pypi/requests@1") is None
    assert parse_deb_purl("pkg:deb/ubuntu/curl@1") is None
    assert parse_deb_purl(
        "pkg:deb/debian/libssl3t64@3.5.4?arch=amd64&upstream=openssl%403.5.4&distro=debian-13"
    ) == ({"libssl3t64", "openssl"}, "trixie")
    assert parse_deb_purl("pkg:deb/debian/acl@2.3") == ({"acl"}, "")

    def finding(name, purl, cve):
        return {
            "component": {"name": name, "version": "1", "purl": purl, "uuid": f"c-{name}"},
            "vulnerability": {"source": "NVD", "vulnId": cve, "severity": "HIGH", "uuid": f"v-{cve}"},
            "analysis": {},
        }

    ssl = "pkg:deb/debian/libssl3t64@3.5.4?upstream=openssl%403.5.4&distro=debian-13"
    findings = [
        finding("libssl3t64", ssl, "CVE-2024-1"),  # tracker: unimportant
        finding("libssl3t64", ssl, "CVE-2024-2"),  # tracker: open/high
        finding("libssl3t64", ssl, "CVE-2024-3"),  # not in tracker
        finding("libssl3t64", ssl, "DEBIAN-CVE-2024-2"),  # DT's OSV id for the same CVE
        finding("acl", "pkg:deb/debian/acl@2.3", "CVE-2024-1"),  # no distro: release unknown
        finding("requests", "pkg:pypi/requests@2", "CVE-2024-1"),  # not Debian: ignored
    ]
    tracker_doc = {
        "openssl": {
            "CVE-2024-1": {"releases": {"trixie": {"status": "open", "urgency": "unimportant"}}},
            "CVE-2024-2": {
                "releases": {
                    "trixie": {"status": "resolved", "urgency": "high", "fixed_version": "3.5.5-1"},
                    "bookworm": {"status": "open", "urgency": "low"},
                }
            },
        }
    }

    def dt_route(m, url, h, b):
        if "/project/tag/team-dev" in url:
            proj = [{"uuid": "p1", "name": "app", "active": True}]
            return Response(200, json.dumps(proj).encode(), {})
        if "/project/tag/" in url:
            return Response(200, b"[]", {})
        return Response(200, json.dumps(findings).encode(), {})

    dt = DependencyTrack("http://dt", "k", transport=FakeTransport({"GET /api/v1/": dt_route}))
    tt = FakeTransport({"GET /tracker/data/json": tracker_doc})
    tracker = DebianTracker(tmp_path, transport=tt, min_packages=0)

    rows, unmatched, errors = debian_findings(inv, dt, tracker)
    assert errors == []
    assert [(r.vuln_id, r.urgency, r.status, r.fixed, r.package, r.release) for r in rows] == [
        ("CVE-2024-2", "high", "resolved", "3.5.5-1", "openssl", "trixie"),
        ("DEBIAN-CVE-2024-2", "high", "resolved", "3.5.5-1", "openssl", "trixie"),
        ("CVE-2024-1", "unimportant", "open", "", "openssl", "trixie"),
    ]
    assert (rows[0].project_uuid, rows[0].component_uuid, rows[0].vuln_uuid) == (
        "p1",
        "c-libssl3t64",
        "v-CVE-2024-2",
    )
    assert unmatched == 2  # CVE-2024-3 (not listed) and the acl finding (release unknown)
    assert [c[1] for c in tt.calls] == ["https://security-tracker.debian.org/tracker/data/json"]

    only, _, _ = debian_findings(inv, dt, tracker, ignorable_only=True)
    assert [r.vuln_id for r in only] == ["CVE-2024-1"]
    forced, _, _ = debian_findings(inv, dt, tracker, release="bookworm")
    assert [(r.vuln_id, r.urgency) for r in forced] == [
        ("CVE-2024-2", "low"),
        ("DEBIAN-CVE-2024-2", "low"),
    ]
    assert len(tt.calls) == 1  # one download, then the in-memory index


def test_ignore_writes_reviewed_findings_to_dt_once(tmp_path):
    from datetime import date

    from vulnflow.net import Http
    from vulnflow.triage import ReviewFileError, apply_ignores, load_review

    row = {
        "team": "dev",
        "project": "app",
        "project_uuid": "P1",
        "component": "libssl3t64",
        "version": "3.5.4",
        "component_uuid": "C1",
        "vuln_id": "CVE-2024-1",
        "vuln_uuid": "V1",
        "urgency": "unimportant",
        "status": "open",
        "release": "trixie",
        "package": "openssl",
    }
    other = {**row, "component_uuid": "C2", "component": "libcrypto3", "vuln_uuid": "V2"}
    f = tmp_path / "review.json"
    f.write_text(json.dumps([row, row, other]), encoding="utf-8")  # row twice: deduplicated

    items = load_review(f, today=date(2026, 11, 23))
    assert [(i.component_uuid, i.vuln_uuid) for i in items] == [("C1", "V1"), ("C2", "V2")]
    assert items[0].comment == (
        "Debian tracker: unimportant (open) in trixie, source package openssl; "
        "reviewed 2026-11-23 via vulnflow"
    )

    state = {"C2": {"analysisState": "NOT_AFFECTED", "isSuppressed": True}}  # already done

    def get_route(m, url, h, b):
        for comp, cur in state.items():
            if f"component={comp}&" in url:
                return Response(200, json.dumps(cur).encode(), {})
        return Response(404, b'{"detail":"none"}', {})

    t = FakeTransport({"GET /api/v1/analysis": get_route, "PUT /api/v1/analysis": {}})
    http = Http("http://dt", transport=t)
    written, skipped, _, errors = apply_ignores(http, items, "NOT_AFFECTED", "REQUIRES_ENVIRONMENT")
    assert errors == []
    assert [i.component_uuid for i in written] == ["C1"]
    assert [i.component_uuid for i in skipped] == ["C2"]
    puts = [c for c in t.calls if c[0] == "PUT"]
    assert len(puts) == 1 and puts[0][1] == "http://dt/api/v1/analysis"
    assert json.loads(puts[0][3]) == {
        "project": "P1",
        "component": "C1",
        "vulnerability": "V1",
        "analysisState": "NOT_AFFECTED",
        "comment": items[0].comment,
        "isSuppressed": True,
        "analysisJustification": "REQUIRES_ENVIRONMENT",
    }

    # a bad row rejects the whole file, nothing is half-applied
    f.write_text(json.dumps([row, {**row, "vuln_uuid": ""}]), encoding="utf-8")
    with pytest.raises(ReviewFileError, match=r"row 1.*vuln_uuid"):
        load_review(f)
    f.write_text('{"not": "a list"}', encoding="utf-8")
    with pytest.raises(ReviewFileError):
        load_review(f)


def test_ignore_overwrite_corrects_justification_of_a_suppressed_finding(tmp_path):
    from vulnflow.net import Http
    from vulnflow.triage import IgnoreItem, apply_ignores

    it = IgnoreItem("dev", "app", "P1", "stdlib", "go1.24.4", "C1", "CVE-2025-47906", "V1", "c")
    cur = {
        "analysisState": "NOT_AFFECTED",
        "analysisJustification": "CODE_NOT_REACHABLE",
        "isSuppressed": True,
    }

    def run(justification, overwrite):
        t = FakeTransport(
            {
                "GET /api/v1/analysis": lambda m, u, h, b: Response(200, json.dumps(cur).encode(), {}),
                "PUT /api/v1/analysis": {},
            }
        )
        ledger = tmp_path / "ledger.jsonl"
        res = apply_ignores(
            Http("http://dt", transport=t),
            [it],
            "NOT_AFFECTED",
            justification,
            overwrite=overwrite,
            ledger=ledger,
        )
        return res, [json.loads(c[3]) for c in t.calls if c[0] == "PUT"], ledger

    # without --overwrite a suppressed finding in that state counts as done, as before
    (written, skipped, _, errs), puts, _ = run("REQUIRES_ENVIRONMENT", False)
    assert (written, [i.vuln_id for i in skipped], puts, errs) == ([], ["CVE-2025-47906"], [], [])
    # the same justification is a no-op even with --overwrite (no duplicate comment)
    (written, skipped, _, _), puts, _ = run("CODE_NOT_REACHABLE", True)
    assert (written, len(skipped), puts) == ([], 1, [])
    # --overwrite with a different justification rewrites it and records the old one
    (written, skipped, _, errs), puts, ledger = run("REQUIRES_ENVIRONMENT", True)
    assert (len(written), skipped, errs) == (1, [], [])
    assert puts[0]["analysisJustification"] == "REQUIRES_ENVIRONMENT" and puts[0]["isSuppressed"] is True
    entry = json.loads(ledger.read_text(encoding="utf-8").splitlines()[-1])
    assert (entry["previous_state"], entry["previous_justification"]) == (
        "NOT_AFFECTED",
        "CODE_NOT_REACHABLE",
    )


def test_disputed_marker_must_lead_the_description():
    from vulnflow.disputed import disputed_marker

    assert disputed_marker("** DISPUTED ** A flaw in foo. Vendor says no.") == (
        "DISPUTED",
        "A flaw in foo. Vendor says no.",
    )
    assert disputed_marker("  ** reject ** DO NOT USE THIS CANDIDATE NUMBER.") == (
        "REJECT",
        "DO NOT USE THIS CANDIDATE NUMBER.",
    )
    assert disputed_marker("** REJECTED ** withdrawn") == ("REJECT", "withdrawn")
    assert disputed_marker("A flaw in foo. ** DISPUTED ** appears later") is None
    assert disputed_marker("") is None and disputed_marker("plain description") is None


def test_disputed_findings_and_ignore_roundtrip(inv, tmp_path):
    from datetime import date

    from vulnflow.disputed import disputed_findings
    from vulnflow.net import Http
    from vulnflow.triage import apply_ignores, load_review

    def finding(vid, desc, comp="foo"):
        return {
            "component": {"name": comp, "version": "1", "uuid": f"c-{comp}"},
            "vulnerability": {
                "source": "NVD",
                "vulnId": vid,
                "severity": "HIGH",
                "uuid": f"v-{vid}",
                "description": desc,
            },
            "analysis": {},
        }

    findings = [
        finding("CVE-2020-1", "** DISPUTED ** Foo allows X. " + "pad " * 80),
        finding("CVE-2020-2", "** REJECT ** DO NOT USE THIS CANDIDATE NUMBER."),
        finding("CVE-2020-3", "A normal vulnerability in foo."),
        finding("CVE-2020-4", ""),  # no description on the finding: looked up on the record
    ]

    def dt_route(m, url, h, b):
        if "/project/tag/team-dev" in url:
            proj = [{"uuid": "p1", "name": "app", "active": True}]
            return Response(200, json.dumps(proj).encode(), {})
        if "/project/tag/" in url:
            return Response(200, b"[]", {})
        if "/finding/project/p1" in url:
            return Response(200, json.dumps(findings).encode(), {})
        assert url.endswith("/vulnerability/source/NVD/vuln/CVE-2020-4")
        return Response(200, json.dumps({"description": "** DISPUTED ** from the record"}).encode(), {})

    dt = DependencyTrack("http://dt", "k", transport=FakeTransport({"GET /api/v1/": dt_route}))
    res = disputed_findings(inv, dt)  # no NVD feeds: only the description prefix
    rows, checked, errors = res.rows, res.checked, res.errors
    assert errors == [] and checked == 4 and res.unchecked == 0
    assert [(r.vuln_id, r.marker) for r in rows] == [
        ("CVE-2020-2", "REJECT"),  # withdrawn first
        ("CVE-2020-1", "DISPUTED"),
        ("CVE-2020-4", "DISPUTED"),
    ]
    assert rows[1].reason.startswith('CVE-2020-1 is marked DISPUTED in its CVE record: "Foo allows X.')
    assert rows[1].reason.endswith('…"') and len(rows[1].reason) < 260
    assert (rows[1].project_uuid, rows[1].component_uuid, rows[1].vuln_uuid) == (
        "p1",
        "c-foo",
        "v-CVE-2020-1",
    )

    # the same JSON `disputed --json` prints is what `ignore` reads
    review = tmp_path / "review.json"
    review.write_text(json.dumps([asdict(r) for r in rows[:1]]), encoding="utf-8")
    items = load_review(review, today=date(2026, 11, 23))
    assert items[0].comment == (
        "CVE-2020-2 is marked REJECT in its CVE record: "
        '"DO NOT USE THIS CANDIDATE NUMBER."; reviewed 2026-11-23 via vulnflow'
    )
    t = FakeTransport({"GET /api/v1/analysis": Response(404, b"{}", {}), "PUT /api/v1/analysis": {}})
    written, _, _, errs = apply_ignores(Http("http://dt", transport=t), items, "NOT_AFFECTED")
    assert errs == [] and len(written) == 1
    put = next(c for c in t.calls if c[0] == "PUT")
    assert json.loads(put[3])["comment"] == items[0].comment


def _nvd_feed(records: list[dict]) -> tuple[bytes, bytes]:
    """(feed .json.gz body, .meta body) in NVD's JSON 2.0 feed layout."""
    import gzip
    import hashlib

    raw = json.dumps(
        {"resultsPerPage": len(records), "format": "NVD_CVE", "vulnerabilities": records}
    ).encode()
    meta = (
        f"lastModifiedDate:2026-11-21T03:04:08-05:00\nsha256:{hashlib.sha256(raw).hexdigest().upper()}\n"
    )
    return gzip.compress(raw), meta.encode()


def _nvd_cve(
    cid: str,
    desc: str,
    status: str = "Modified",
    tags: list[str] | None = None,
    matches: list[dict] | None = None,
    published: str = "2010-04-05T16:30:00.000",
) -> dict:
    cve: dict[str, Any] = {
        "id": cid,
        "published": published,
        "vulnStatus": status,
        "descriptions": [{"lang": "es", "value": "otro"}, {"lang": "en", "value": desc}],
    }
    if tags:
        cve["cveTags"] = [{"sourceIdentifier": "cve@mitre.org", "tags": tags}]
    if matches:
        cve["configurations"] = [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": matches}]}]
    return {"cve": cve}


def _cpe(product: str, version: str = "*", vulnerable: bool = True, **bounds: str) -> dict:
    vendor, name = product.split(":")
    return {
        "vulnerable": vulnerable,
        "criteria": f"cpe:2.3:a:{vendor}:{name}:{version}:*:*:*:*:*:*:*",
        **bounds,
    }


def test_nvd_feed_is_read_record_by_record_and_checksummed():
    from vulnflow.disputed import scan_feed

    records = [
        _nvd_cve(
            "CVE-2018-20225", "pip installs the highest version. NOTE: intended.", tags=["disputed"]
        ),
        _nvd_cve("CVE-2018-1", "Rejected reason: duplicate of CVE-2018-2.", status="Rejected"),
        _nvd_cve("CVE-2018-2", "Plain flaw, café", tags=["exclusively-hosted-service"]),
        _nvd_cve("CVE-2018-3", "** DISPUTED ** old style", status="Analyzed"),
        _nvd_cve("CVE-2018-4", "Assigned to an EOL product.", tags=["unsupported-when-assigned"]),
    ]
    body, meta = _nvd_feed(records)
    want = meta.decode().split("sha256:")[1].strip()
    for chunk in (7, 1 << 20):  # 7 bytes: records, keys and the "é" span reads
        ids, flags, sha, anyver = scan_feed(body, chunk=chunk)
        assert anyver == {}  # none of these list a product
        assert sha == want
        assert ids == ["CVE-2018-20225", "CVE-2018-1", "CVE-2018-2", "CVE-2018-3", "CVE-2018-4"]
        assert flags == {
            "CVE-2018-20225": ["DISPUTED", "NOTE: intended."],
            "CVE-2018-1": ["REJECT", "Rejected reason: duplicate of CVE-2018-2."],
            "CVE-2018-3": ["DISPUTED", "old style"],
            "CVE-2018-4": ["UNSUPPORTED", "Assigned to an EOL product."],
        }
    import gzip

    with pytest.raises(ValueError, match="ends inside"):
        scan_feed(gzip.compress(b'{"vulnerabilities": [{"cve": {"id": "CVE-2018-1"}},'))


def test_nvd_feeds_download_once_per_year_and_recheck_the_meta(tmp_path):
    import os

    from vulnflow.disputed import NvdFeeds

    body18, meta18 = _nvd_feed([_nvd_cve("CVE-2018-20225", "x NOTE: intended.", tags=["disputed"])])
    body02, meta02 = _nvd_feed([_nvd_cve("CVE-1999-0001", "old")])
    routes: dict[str, object] = {
        "GET /nvdcve-2.0-2018.meta": Response(200, meta18, {}),
        "GET /nvdcve-2.0-2018.json.gz": Response(200, body18, {}),
        "GET /nvdcve-2.0-2002.meta": Response(200, meta02, {}),
        "GET /nvdcve-2.0-2002.json.gz": Response(200, body02, {}),
    }
    t = FakeTransport(routes)
    notes: list[str] = []
    nvd = NvdFeeds(tmp_path, transport=t, url="https://nvd.test/feeds", notify=notes.append)
    assert nvd.flag("CVE-2018-20225") == ("DISPUTED", "NOTE: intended.")
    assert nvd.knows("CVE-2018-20225") and not nvd.knows("CVE-2018-9")  # not in the feed (yet)
    assert nvd.knows("CVE-1999-0001") and nvd.flag("CVE-1999-0001") is None  # 1999-2001: 2002 feed
    assert not nvd.knows("CVE-2019-1") and nvd.errors == [
        "NVD feed 2019: GET https://nvd.test/feeds/nvdcve-2.0-2019.meta -> HTTP 404: "
        '{"detail":"not found"}'
    ]
    assert notes == ["downloading NVD feed 2018", "downloading NVD feed 2002"]
    assert [c[1].rsplit("/", 1)[1] for c in t.calls] == [
        "nvdcve-2.0-2018.meta",
        "nvdcve-2.0-2018.json.gz",
        "nvdcve-2.0-2002.meta",
        "nvdcve-2.0-2002.json.gz",
        "nvdcve-2.0-2019.meta",
    ]
    assert not (tmp_path / "nvd" / "nvdcve-2.0-2018.json.gz").exists()  # only the small index

    t.calls.clear()  # within a day: the index on disk, nothing fetched
    assert NvdFeeds(tmp_path, transport=t, url="https://nvd.test/feeds").flag("CVE-2018-20225")
    assert t.calls == []

    index = tmp_path / "nvd" / "nvdcve-2.0-2018.flags.json"
    os.utime(index, (0, 0))  # a day later, same sha256: only the .meta
    assert NvdFeeds(tmp_path, transport=t, url="https://nvd.test/feeds").flag("CVE-2018-20225")
    assert [c[1].rsplit("/", 1)[1] for c in t.calls] == ["nvdcve-2.0-2018.meta"]

    t.calls.clear()  # changed upstream, but the download does not match the new .meta
    os.utime(index, (0, 0))
    routes["GET /nvdcve-2.0-2018.meta"] = Response(200, b"sha256:" + b"0" * 64 + b"\n", {})
    stale = NvdFeeds(tmp_path, transport=t, url="https://nvd.test/feeds")
    assert stale.flag("CVE-2018-20225") == ("DISPUTED", "NOTE: intended.")  # stale beats nothing
    assert len(stale.errors) == 1 and "does not match the .meta file" in stale.errors[0]


def test_nvd_any_version_rules_and_the_index_format_upgrade(tmp_path):
    from vulnflow.disputed import INDEX_FORMAT, NvdFeeds, scan_feed, unbounded_products

    safari_any = _nvd_cve(
        "CVE-2010-1179",
        "Safari on iPhone OS 3.1.3 ...",
        matches=[
            _cpe("apple:safari"),  # every version: NVD's data error
            {"vulnerable": False, "criteria": "cpe:2.3:o:apple:iphone_os:3.1.3:*:*:*:*:*:*:*"},
        ],
    )
    assert unbounded_products(safari_any["cve"]) == ["apple:safari"]
    bounded = [
        _cpe("apple:safari", versionEndExcluding="4.0.5"),  # a range
        _cpe("haxx:curl", "7.1.0"),  # an exact version
        _cpe("gnu:wget", "-"),  # "not applicable", not "every version"
        _cpe("vim:vim", vulnerable=False),  # not the vulnerable part
    ]
    assert unbounded_products(_nvd_cve("CVE-2010-2", "x", matches=bounded)["cve"]) == []

    body, meta = _nvd_feed([safari_any, _nvd_cve("CVE-2010-2", "x", matches=bounded)])
    _, _, _, anyver = scan_feed(body)
    assert anyver == {"CVE-2010-1179": ["2010-04-05", ["apple:safari"]]}

    # an index written before ANY-VERSION existed is rebuilt although the feed is unchanged
    index = tmp_path / "nvd" / "nvdcve-2.0-2010.flags.json"
    index.parent.mkdir(parents=True)
    sha = meta.decode().split("sha256:")[1].strip()
    index.write_text(json.dumps({"sha256": sha, "ids": ["CVE-2010-1179"], "flags": {}}))
    t = FakeTransport(
        {
            "GET /nvdcve-2.0-2010.meta": Response(200, meta, {}),
            "GET /nvdcve-2.0-2010.json.gz": Response(200, body, {}),
        }
    )
    nvd = NvdFeeds(tmp_path, transport=t, url="https://nvd.test/feeds")
    assert nvd.any_version("CVE-2010-1179") == ("2010-04-05", {"apple:safari"})
    assert nvd.any_version("CVE-2010-2") is None
    assert [c[1].rsplit("/", 1)[1] for c in t.calls] == [
        "nvdcve-2.0-2010.meta",
        "nvdcve-2.0-2010.json.gz",
    ]
    assert json.loads(index.read_text())["format"] == INDEX_FORMAT


def _quicktime_2007(pins=("10.3.9", "10.4.9", "10.5.8"), extra=None) -> dict:
    """NVD's CVE-2007-6166, shortened: QuickTime on Windows, or any Safari on old Mac OS X."""

    def node(*matches):
        return {"operator": "OR", "negate": False, "cpeMatch": list(matches)}

    def running_on(name, version):
        return {"vulnerable": False, "criteria": f"cpe:2.3:o:{name}:{version}:*:*:*:*:*:*:*"}

    rec = _nvd_cve("CVE-2007-6166", "QuickTime before 7.3.1", published="2007-11-29T01:46:00.000")
    rec["cve"]["configurations"] = [
        {"operator": "AND", "nodes": [node(_cpe("apple:quicktime", versionEndIncluding="7.3")),
                                      node(running_on("microsoft:windows_xp", "*"))]},
        {"operator": "AND", "nodes": [node(_cpe("apple:safari")),
                                      node(*(running_on("apple:mac_os_x", v) for v in pins))]},
        *([extra] if extra else []),
    ]  # fmt: skip
    return rec


def test_nvd_macos_conditions():
    from vulnflow.disputed import macos_conditions

    def conditions(**kw):
        return macos_conditions(_quicktime_2007(**kw)["cve"])

    assert conditions() == {"apple:safari": ["10.3.9", "10.4.9", "10.5.8"]}
    assert conditions(pins=("10.5.8", "*")) == {}  # any macOS
    assert conditions(pins=("10.5.8", "-")) == {}
    # another configuration lists Safari without the condition
    free = {"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [_cpe("apple:safari")]}]}
    assert conditions(extra=free) == {}
    negated = _quicktime_2007()["cve"]
    negated["configurations"][1]["nodes"][1]["negate"] = True
    assert macos_conditions(negated) == {}
    either = _quicktime_2007()["cve"]
    either["configurations"][1]["operator"] = "OR"
    assert macos_conditions(either) == {}


def _nvd_index(data_dir, records) -> None:
    from vulnflow.disputed import INDEX_FORMAT, scan_feed

    ids, flags, sha, anyver = scan_feed(_nvd_feed(records)[0])
    (data_dir / "nvd").mkdir(exist_ok=True)
    (data_dir / "nvd" / "nvdcve-2.0-2007.flags.json").write_text(
        json.dumps({"format": INDEX_FORMAT, "sha256": sha, "ids": ids, "flags": flags, "anyver": anyver})
    )


def test_ranking_caps_nvd_data_errors_on_a_newer_macos_even_in_kev(inv, tmp_path):
    """CVE-2007-6166 (VulnCheck KEV) was P1 on Safari 27.3.1: NVD lists every Safari version,
    but only on Mac OS X 10.3.9-10.5.8, and Dependency-Track ignores that condition."""
    from vulnflow import report
    from vulnflow.clients import DTProject
    from vulnflow.findrows import load_findings
    from vulnflow.ranking import VectorCache, rank_finding, to_ranked

    f = tmp_path / "machines.toml"
    f.write_text('[hosts.mbp]\nkind = "macos"\nteam = "dev"\n')
    machines = load_machines(f, inv.teams)
    kev = {"CVE-2007-6166": {"cveID": "CVE-2007-6166"}}
    finding = {
        "component": {"name": "Safari", "version": "27.3.1", "uuid": "c1",
                      "cpe": "cpe:2.3:a:apple:safari:27.3.1:*:*:*:*:*:*:*"},
        "vulnerability": {"vulnId": "CVE-2007-6166", "source": "NVD", "severity": "HIGH",
                          "uuid": "v1"},
        "analysis": {},
    }  # fmt: skip

    def rank(name="host:mbp", version="macos-27.3.1", m=machines):
        p = DTProject("p1", name, version, True, ["team-dev"])
        # a new cache each time: the index is read once per cache
        return p, rank_finding(p, finding, inv.rules, kev, VectorCache(None, tmp_path / "v.json"), m)[0]

    assert rank()[1].tier == 1  # no NVD index: nothing changes
    _nvd_index(tmp_path, [_quicktime_2007()])
    p, verdict = rank()
    assert verdict.tier == 4 and verdict.data_error
    assert verdict.reasons[-1] == (
        "check: NVD data error: every apple:safari version listed, but only on macOS "
        "10.3.9-10.5.8; this host runs 27.3.1"
    )
    assert to_ranked("dev", p, finding, verdict, None, None, kev).kev is False
    assert rank(version="macos-10.5.8")[1].tier == 1  # a Mac it is about
    assert rank(version="macos-10.4.11")[1].tier == 1
    assert rank(version="debian-13")[1].tier == 1
    assert rank(name="host:other")[1].tier == 1  # not an agent's: the version is only a claim
    assert rank(name="container:x")[1].tier == 1
    assert rank(m=None)[1].tier == 1

    # the views: neither KEV nor urgent any more
    portfolio = FakePortfolio(
        [{"uuid": "p1", "name": "host:mbp", "version": "macos-27.3.1", "active": True,
          "tags": [{"name": "team-dev"}]}],
        {"p1": [finding]},
    )  # fmt: skip
    dt = DependencyTrack("http://dt", "k", transport=portfolio)
    errors: list[str] = []
    vectors = VectorCache(None, tmp_path / "v.json")
    [row] = load_findings(inv, dt, kev, errors, vectors, machines)
    assert (row.tier, row.kev) == (4, False)
    [of] = report.collect_findings(inv, dt, errors, kev, vectors, machines).values()
    assert of.tier == 4 and not report.is_kev(of, kev) and not errors

    # an exact version NVD lists on a current macOS line: it may be real
    _nvd_index(tmp_path, [_quicktime_2007(pins=("10.5.8", "27.1"))])
    assert rank()[1].tier == 1
    # not for every version of the product: a real range
    _nvd_index(tmp_path, [_nvd_cve("CVE-2007-6166", "x", matches=[_cpe("apple:quicktime")])])
    assert rank()[1].tier == 1


def test_an_older_nvd_index_still_serves_offline(tmp_path):
    from vulnflow.disputed import NvdFeeds

    index = tmp_path / "nvd" / "nvdcve-2.0-2010.flags.json"
    index.parent.mkdir()
    doc = {"format": 2, "sha256": "x", "ids": ["CVE-2010-1179"], "flags": {},
           "anyver": {"CVE-2010-1179": ["2010-04-05", ["apple:safari"]]}}  # fmt: skip
    index.write_text(json.dumps(doc))
    nvd = NvdFeeds(tmp_path, offline=True)
    assert nvd.any_version("CVE-2010-1179") == ("2010-04-05", {"apple:safari"})
    assert nvd.macos_versions("CVE-2010-1179", "apple:safari") == []


def test_dt2dojo_reads_the_hosts_nvd_indexes():
    text = (ROOT / "deploy" / "docker-compose.glue.yml").read_text(encoding="utf-8")
    dt2dojo = text[text.index("\n  dt2dojo:") : text.index("\nvolumes:")]
    assert "      - ../data/nvd:/app/data/nvd:ro\n" in dt2dojo
    assert "mkdir -p data/nvd" in (ROOT / "vulnflow.sh").read_text(encoding="utf-8")


def test_disputed_lists_unmapped_go_advisories(inv):
    from vulnflow.disputed import disputed_findings

    def finding(vid, version, desc):
        return {
            "component": {"name": "github.com/grafana/grafana", "version": version, "uuid": "c1",
                          "purl": f"{_GRAFANA}@{version}"},
            "vulnerability": {"source": "OSV", "vulnId": vid, "uuid": f"v-{vid}",
                              "severity": "UNASSIGNED", "description": desc,
                              "aliases": [{"ghsaId": "GHSA-real"}]},
            "analysis": {},
        }  # fmt: skip

    findings = [
        finding("GO-1", "13.3.2", _GO_NOTE),  # outside GitHub's ranges: listed
        finding("GO-2", "13.0.1", _GO_NOTE),  # inside: not listed
        finding("GO-3", "13.3.2", "A plain Go report."),  # no note: not listed
    ]
    record = _github_record((_GRAFANA, "13.0.0", "", "", "13.0.2"))
    portfolio = FakePortfolio(
        [{"uuid": "p1", "name": "container:grafana", "version": "1", "active": True,
          "tags": [{"name": "team-dev"}]}],
        {"p1": findings},
    )  # fmt: skip
    github_reads = []

    def transport(method, url, headers, body, timeout):
        if "/vulnerability/source/GITHUB/vuln/GHSA-real" in url:
            github_reads.append(url)
            return Response(200, json.dumps(record).encode(), {})
        return portfolio(method, url, headers, body, timeout)

    res = disputed_findings(inv, DependencyTrack("http://dt", "k", transport=transport))
    assert [(r.vuln_id, r.marker) for r in res.rows] == [("GO-1", "UNMAPPED-GO")]
    assert res.rows[0].reason == (
        "GO-1: Go advisory with unmapped versions; GitHub GHSA-real ranges don't include 13.3.2"
    )
    assert len(github_reads) == 1 and res.errors == []


def test_disputed_flags_old_cves_nvd_lists_for_every_version(inv, tmp_path):
    from datetime import date

    from vulnflow.disputed import NvdFeeds, disputed_findings

    def finding(vid, cpe, version="27.2", comp="Safari"):
        return {
            "component": {"name": comp, "version": version, "uuid": f"c-{comp}", "cpe": cpe},
            "vulnerability": {
                "source": "NVD",
                "vulnId": vid,
                "severity": "HIGH",
                "uuid": f"v-{vid}",
                "description": "x",
            },
            "analysis": {},
        }

    safari = "cpe:2.3:a:apple:safari:27.2:*:*:*:*:*:*:*"
    findings = [
        finding("CVE-2010-1179", safari),  # every version, 2010: flagged
        finding("CVE-2010-2", safari),  # Safari with a version range: not flagged
        finding(
            "CVE-2010-3", "cpe:2.3:a:gnu:wget:1.25:*:*:*:*:*:*:*", "1.25", "wget"
        ),  # wget not listed
        finding("CVE-2026-4", safari),  # every version, but recent: not flagged
    ]

    def dt_route(m, url, h, b):
        if "/project/tag/team-dev" in url:
            return Response(
                200,
                json.dumps(
                    [{"uuid": "p1", "name": "host:mbp", "version": "macos-27", "active": True}]
                ).encode(),
                {},
            )
        if "/project/tag/" in url:
            return Response(200, b"[]", {})
        return Response(200, json.dumps(findings).encode(), {})

    b10, m10 = _nvd_feed(
        [
            _nvd_cve("CVE-2010-1179", "x", matches=[_cpe("apple:safari")]),
            _nvd_cve("CVE-2010-2", "x", matches=[_cpe("apple:safari", versionEndExcluding="5.0")]),
            _nvd_cve("CVE-2010-3", "x", matches=[_cpe("apple:safari")]),
        ]
    )
    b26, m26 = _nvd_feed(
        [
            _nvd_cve(
                "CVE-2026-4", "x", matches=[_cpe("apple:safari")], published="2026-11-01T00:00:00.000"
            )
        ]
    )
    t = FakeTransport(
        {
            "GET /nvdcve-2.0-2010.meta": Response(200, m10, {}),
            "GET /nvdcve-2.0-2010.json.gz": Response(200, b10, {}),
            "GET /nvdcve-2.0-2026.meta": Response(200, m26, {}),
            "GET /nvdcve-2.0-2026.json.gz": Response(200, b26, {}),
        }
    )
    nvd = NvdFeeds(tmp_path, transport=t, url="https://nvd.test/feeds")
    dt = DependencyTrack("http://dt", "k", transport=FakeTransport({"GET /api/v1/": dt_route}))
    res = disputed_findings(inv, dt, nvd=nvd, today=date(2026, 11, 24))
    assert res.errors == [] and [(r.vuln_id, r.marker) for r in res.rows] == [
        ("CVE-2010-1179", "ANY-VERSION")
    ]
    assert res.rows[0].reason == (
        'CVE-2010-1179 is marked ANY-VERSION in NVD: "NVD lists apple:safari as vulnerable in '
        'every version (no version range); published 2010-04-05, installed 27.2"'
    )
    off = disputed_findings(inv, dt, nvd=nvd, any_version_years=0, today=date(2026, 11, 24))
    assert off.rows == []


def test_disputed_uses_nvd_tags_and_counts_what_nvd_cannot_answer(inv, tmp_path):
    from vulnflow.disputed import NvdFeeds, disputed_findings

    def finding(vid, desc=""):
        return {
            "component": {"name": "pip", "version": "24.0", "uuid": "c-pip"},
            "vulnerability": {"source": "NVD", "vulnId": vid, "severity": "HIGH", "uuid": f"v-{vid}"}
            | ({"description": desc} if desc else {"description": "plain text from DT"}),
            "analysis": {},
        }

    findings = [
        finding("CVE-2018-20225"),  # disputed only in NVD's cveTags, not in DT's description
        finding("CVE-2018-1"),  # rejected
        finding("DEBIAN-CVE-2018-1"),  # DT's OSV id for the same CVE: looked up as CVE-2018-1
        finding("CVE-2026-99999"),  # newer than the feed
        finding("GHSA-xxxx-yyyy-zzzz"),  # not a CVE: not counted as unchecked
        finding("CVE-2018-5", "** DISPUTED ** old prefix still counts"),
    ]

    def dt_route(m, url, h, b):
        if "/project/tag/team-dev" in url:
            proj = [{"uuid": "p1", "name": "container:app", "version": "1.2", "active": True}]
            return Response(200, json.dumps(proj).encode(), {})
        if "/project/tag/" in url:
            return Response(200, b"[]", {})
        return Response(200, json.dumps(findings).encode(), {})

    body18, meta18 = _nvd_feed(
        [
            _nvd_cve("CVE-2018-20225", "pip installs it. NOTE: intended.", tags=["disputed"]),
            _nvd_cve("CVE-2018-1", "Rejected reason: not a vulnerability.", status="Rejected"),
            _nvd_cve("CVE-2018-5", "** DISPUTED ** old prefix still counts"),
        ]
    )
    body26, meta26 = _nvd_feed([])
    nvd = NvdFeeds(
        tmp_path,
        url="https://nvd.test/feeds",
        transport=FakeTransport(
            {
                "GET /nvdcve-2.0-2018.meta": Response(200, meta18, {}),
                "GET /nvdcve-2.0-2018.json.gz": Response(200, body18, {}),
                "GET /nvdcve-2.0-2026.meta": Response(200, meta26, {}),
                "GET /nvdcve-2.0-2026.json.gz": Response(200, body26, {}),
            }
        ),
    )
    dt = DependencyTrack("http://dt", "k", transport=FakeTransport({"GET /api/v1/": dt_route}))
    res = disputed_findings(inv, dt, nvd=nvd)
    assert res.errors == [] and res.checked == 6 and res.unchecked == 1
    assert [(r.vuln_id, r.marker, r.project_version) for r in res.rows] == [
        ("CVE-2018-1", "REJECT", "1.2"),
        ("DEBIAN-CVE-2018-1", "REJECT", "1.2"),
        ("CVE-2018-20225", "DISPUTED", "1.2"),
        ("CVE-2018-5", "DISPUTED", "1.2"),
    ]
    assert res.rows[2].reason == 'CVE-2018-20225 is marked DISPUTED in NVD: "NOTE: intended."'


def test_debian_tracker_refuses_a_partial_export(tmp_path, caplog):
    """2026-12-05: Debian served a valid export of 46 source packages for hours; it must
    not replace the cached tracker, nor be used when there is no copy yet."""
    from vulnflow.debian import DebianTracker

    def doc(n: int) -> dict[str, Any]:
        rel = {"releases": {"trixie": {"status": "open", "urgency": "low"}}}
        return {f"pkg{i}": {f"CVE-2026-{i}": rel} for i in range(n)}

    partial = FakeTransport({"GET /tracker/data/json": doc(46)})
    with pytest.raises(ValueError, match="46 source packages, expected 100"):
        DebianTracker(tmp_path, transport=partial, min_packages=100).index()
    assert not (tmp_path / "debian-tracker.json").exists()

    whole = FakeTransport({"GET /tracker/data/json": doc(400)})
    assert len(DebianTracker(tmp_path, transport=whole, min_packages=100).index()) == 400
    cached = (tmp_path / "debian-tracker.json").read_bytes()

    # a stale copy and a download above the floor but under half its size: the copy stays
    old = time.time() - 2 * 86400
    os.utime(tmp_path / "debian-tracker.json", (old, old))
    shrunk = FakeTransport({"GET /tracker/data/json": doc(150)})
    with caplog.at_level("WARNING"):
        idx = DebianTracker(tmp_path, transport=shrunk, min_packages=100).index()
    assert len(idx) == 400
    assert (tmp_path / "debian-tracker.json").read_bytes() == cached
    assert "less than half of the cached" in caplog.text


def test_debian_cli_shows_project_version_and_why_debian_has_no_fix(inv, tmp_path, monkeypatch, capsys):
    import secrets

    from vulnflow.__main__ import main
    from vulnflow.triage import load_review

    monkeypatch.setenv("DT_URL", "http://dt.test")
    monkeypatch.setenv("DT_API_KEY", secrets.token_hex(8))
    env_file = tmp_path / ".env"
    env_file.write_text("")
    purl = "pkg:deb/debian/gnupg@2.4.7-21?distro=debian-13"

    def finding(proj):
        return {
            "component": {"name": "gnupg", "version": "2.4.7-21", "purl": purl, "uuid": f"c-{proj}"},
            "vulnerability": {
                "source": "NVD",
                "vulnId": "CVE-2025-1",
                "severity": "MEDIUM",
                "uuid": "v1",
            },
            "analysis": {},
        }

    def route(m, url, h, b):
        if "/project/tag/team-dev" in url:  # one image name, two hosts, two tags
            proj = [
                {"uuid": "p1", "name": "container:nginx", "version": "1.31.8", "active": True},
                {"uuid": "p2", "name": "container:nginx", "version": "trixie", "active": True},
            ]
            return Response(200, json.dumps(proj).encode(), {})
        if "/project/tag/" in url:
            return Response(200, b"[]", {})
        if "/finding/project/" in url:
            return Response(
                200, json.dumps([finding(url.split("/finding/project/")[1][:2])]).encode(), {}
            )
        assert "/tracker/data/json" in url
        rel = {
            "status": "open",
            "urgency": "not yet assigned",
            "nodsa": "Minor issue",
            "nodsa_reason": "postponed",
            "next_point_update": True,
        }
        return Response(
            200, json.dumps({"gnupg": {"CVE-2025-1": {"releases": {"trixie": rel}}}}).encode(), {}
        )

    monkeypatch.setattr("vulnflow.net.urllib_transport", FakeTransport({"GET ": route}))
    monkeypatch.setattr("vulnflow.debian.MIN_PACKAGES", 1)  # a one-package tracker
    args = ["--env-file", str(env_file), "--inventory", str(INV), "--data-dir", str(tmp_path)]
    assert main([*args, "debian"]) == 0
    out = capsys.readouterr().out.splitlines()
    note = "(fix queued for the next point release; no DSA: Minor issue [postponed])"
    assert out == [
        f"not yet assigned no-fix   dev/container:nginx@1.31.8: gnupg 2.4.7-21 CVE-2025-1 "
        f"(gnupg, trixie) fix: - {note}",
        f"not yet assigned no-fix   dev/container:nginx@trixie: gnupg 2.4.7-21 CVE-2025-1 "
        f"(gnupg, trixie) fix: - {note}",
    ]

    assert main([*args, "debian", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert [(r["project_version"], r["note"]) for r in rows] == [
        ("1.31.8", note[1:-1]),
        ("trixie", note[1:-1]),
    ]
    review = tmp_path / "review.json"
    review.write_text(json.dumps(rows[:1]))
    assert [it.label for it in load_review(review)] == ["dev/container:nginx@1.31.8"]


def test_where_lists_the_file_paths_syft_recorded(tmp_path, monkeypatch, capsys):
    import secrets

    from vulnflow.__main__ import main

    monkeypatch.setenv("DT_URL", "http://dt.test")
    monkeypatch.setenv("DT_API_KEY", secrets.token_hex(8))
    env_file = tmp_path / ".env"
    env_file.write_text("")
    projects = {
        "team-sysadm": [
            {"uuid": "h1", "name": "host:second", "version": "debian-13", "active": True},
            {"uuid": "h0", "name": "host:gone", "version": "debian-12", "active": False},
        ],
    }
    comps = {
        "h1": [
            {"uuid": "c1", "name": "stdlib", "version": "go1.23.3", "purl": "pkg:golang/stdlib@1.23.3"},
            {"uuid": "c2", "name": "stdlib", "version": "go1.24.4", "purl": "pkg:golang/stdlib@1.24.4"},
            {"uuid": "c3", "name": "curl", "version": "8", "purl": "pkg:deb/debian/curl@8"},
        ],
    }

    def prop(n, v, group="syft"):
        return {"groupName": group, "propertyName": f"location:{n}:path", "propertyValue": v}

    props = {
        "c1": [
            prop(1, "usr/local/bin/tool"),
            prop(0, "usr/bin/geoipupdate"),
            {"groupName": "syft", "propertyName": "location:0:layerID", "propertyValue": "x"},
            {"groupName": "syft", "propertyName": "package:language", "propertyValue": "go"},
        ],
        "c2": [],
    }

    def route(m, url, h, b):
        path = url.split("http://dt.test/")[1].split("?")[0]
        if path.startswith("api/v1/project/tag/"):
            return Response(200, json.dumps(projects.get(path.rsplit("/", 1)[1], [])).encode(), {})
        if path.startswith("api/v1/component/project/"):
            return Response(200, json.dumps(comps[path.rsplit("/", 1)[1]]).encode(), {})
        if path.endswith("/property"):
            return Response(200, json.dumps(props[path.split("/")[-2]]).encode(), {})
        raise AssertionError(f"unexpected {m} {url}")

    t = FakeTransport({"GET ": route})
    monkeypatch.setattr("vulnflow.net.urllib_transport", t)
    args = ["--env-file", str(env_file), "--inventory", str(INV), "--data-dir", str(tmp_path)]
    assert main([*args, "where", "STDLIB"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "sysadm/host:second@debian-13: stdlib go1.23.3  /usr/bin/geoipupdate, /usr/local/bin/tool",
        "sysadm/host:second@debian-13: stdlib go1.24.4  (no path recorded)",
    ]
    assert not any("/component/project/h0" in c[1] for c in t.calls)  # inactive: not read

    assert main([*args, "where", "stdlib", "--version", "go1.23.3", "--json"]) == 0
    (row,) = json.loads(capsys.readouterr().out)
    assert row["paths"] == ["/usr/bin/geoipupdate", "/usr/local/bin/tool"]
    assert row["project"] == "host:second" and row["purl"] == "pkg:golang/stdlib@1.23.3"
    assert main([*args, "where", "stdlib", "--project", "nomatch", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []


def test_stats_counts_findings_and_merges_aliases(tmp_path, monkeypatch, capsys):
    import secrets

    from vulnflow.__main__ import main

    monkeypatch.setenv("DT_URL", "http://dt.test")
    monkeypatch.setenv("DT_API_KEY", secrets.token_hex(8))
    env_file = tmp_path / ".env"
    env_file.write_text("")
    airflow = {
        "uuid": "c1",
        "name": "apache-airflow",
        "version": "2.10.4",
        "purl": "pkg:pypi/apache-airflow@2.10.4",
    }
    openssl = {"uuid": "c2", "name": "openssl", "version": "3.0", "purl": "pkg:deb/debian/openssl@3.0"}
    openssl_host = {**openssl, "uuid": "c3"}

    def finding(comp, vuln_id, source, severity, aliases=()):
        vuln = {"vulnId": vuln_id, "source": source, "severity": severity, "aliases": list(aliases)}
        return {"component": comp, "vulnerability": vuln}

    projects = {
        "team-dev": [
            {"uuid": "p1", "name": "container:airflow", "version": "2.10.4", "active": True},
            {"uuid": "p0", "name": "container:old", "version": "1", "active": False},
        ],
        "team-sysadm": [{"uuid": "p2", "name": "host:second", "version": "debian-13", "active": True}],
    }
    findings = {
        "p1": [
            # one issue reported by two sources: DT knows they are aliases
            finding(
                airflow,
                "GHSA-aaaa",
                "GITHUB",
                "CRITICAL",
                [{"ghsaId": "GHSA-aaaa", "cveId": "CVE-2026-1"}],
            ),
            finding(
                airflow,
                "PYSEC-2026-1",
                "OSV",
                "HIGH",
                [{"osvId": "PYSEC-2026-1", "cveId": "CVE-2026-1"}],
            ),
            finding(openssl, "CVE-2026-9", "NVD", "HIGH"),
        ],
        "p2": [finding(openssl_host, "CVE-2026-9", "NVD", "HIGH")],
    }

    def route(m, url, h, b):
        path = url.split("http://dt.test/")[1].split("?")[0]
        if path.startswith("api/v1/project/tag/"):
            return Response(200, json.dumps(projects.get(path.rsplit("/", 1)[1], [])).encode(), {})
        if path.startswith("api/v1/finding/project/"):
            return Response(200, json.dumps(findings[path.rsplit("/", 1)[1]]).encode(), {})
        raise AssertionError(f"unexpected {m} {url}")

    t = FakeTransport({"GET ": route})
    monkeypatch.setattr("vulnflow.net.urllib_transport", t)
    args = ["--env-file", str(env_file), "--inventory", str(INV), "--data-dir", str(tmp_path)]
    assert main([*args, "stats", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert not any("/finding/project/p0" in c[1] for c in t.calls)  # inactive: not read
    assert (out["projects"], out["findings"], out["issues"], out["vulnerabilities"]) == (2, 4, 3, 2)

    def row(table, name):
        return next(r for r in out[table] if r["name"] == name)

    # the alias pair counts once, at the higher severity, under its CVE id
    assert row("by_project", "container:airflow@2.10.4") == {
        "name": "container:airflow@2.10.4",
        "issues": 2,
        "projects": 1,
        "severities": {"CRITICAL": 1, "HIGH": 1},
    }
    assert row("by_vulnerability", "CVE-2026-1")["severities"] == {"CRITICAL": 1}
    # spread: openssl's CVE is on both projects and ranks first
    assert out["by_vulnerability"][0] == {
        "name": "CVE-2026-9",
        "issues": 2,
        "projects": 2,
        "severities": {"HIGH": 2},
    }
    assert row("by_kind", "container")["issues"] == 2 and row("by_kind", "host")["issues"] == 1
    assert row("by_ecosystem", "deb")["projects"] == 2
    # sources are raw findings: the merged pair still shows under both
    assert {r["name"]: r["issues"] for r in out["by_source"]} == {"NVD": 2, "GITHUB": 1, "OSV": 1}

    assert main([*args, "stats", "--team", "sysadm", "--top", "1"]) == 0
    text = capsys.readouterr().out
    assert text.splitlines()[0] == (
        "1 active projects, 1 open findings, 1 issues after merging aliases, 1 distinct vulnerabilities"
    )
    assert "host:second@debian-13" in text and "container:airflow" not in text
    assert main([*args, "stats", "--team", "nope"]) == 2


def test_stats_starts_with_what_to_do_and_counts_repeated_containers_once(tmp_path):
    from vulnflow.stats import Stats, collect, headline, render

    def finding(vuln_id):
        return {
            "component": {"name": "openssl", "version": "3.0", "purl": "pkg:deb/debian/openssl@3.0"},
            "vulnerability": {"vulnId": vuln_id, "source": "NVD", "severity": "HIGH"},
        }

    names = {
        "p1": ("container:airflow-scheduler", "latest+web1"),
        "p2": ("container:airflow-worker", "latest+web1"),  # the same findings: a repeat
        "p3": ("container:airflow-worker", "latest+web2"),  # another host: not one
        "p4": ("container:other", "latest+web1"),  # other findings: not one
        "p5": ("host:web1", "debian-13"),
    }
    both = [finding("CVE-2026-1"), finding("CVE-2026-2")]
    findings = {"p1": both, "p2": both[::-1], "p3": both, "p4": both[:1], "p5": both}

    def route(m, url, h, b):
        path = url.split("http://dt.test/")[1].split("?")[0]
        if path == "api/v1/project/tag/team-dev":
            rows = [{"uuid": u, "name": n, "version": v, "active": True} for u, (n, v) in names.items()]
            return Response(200, json.dumps(rows).encode(), {})
        if path.startswith("api/v1/project/tag/"):
            return Response(200, b"[]", {})
        return Response(200, json.dumps(findings[path.rsplit("/", 1)[1]]).encode(), {})

    dt = DependencyTrack("http://dt.test", "k", transport=FakeTransport({"GET ": route}))
    stats = collect(load_inventory(INV), dt)
    assert (stats.issues, stats.repeats) == (9, 2)
    assert "7 issues without repeats" in render(stats)
    assert "without repeats" not in render(Stats())

    path = tmp_path / "fixes.json"
    assert headline(path) == []  # no round yet
    places = {"findings": 3, "projects": ["host:web1"], "components": {}}
    path.write_text(
        json.dumps(
            {
                "format": 1,
                "at": "2027-01-01T12:13:35+00:00",
                "fixes": [
                    {"needs_action": True, "teams": {"dev": places, "sysadm": places}},
                    {"needs_action": False, "teams": {"sysadm": places}},
                ],
                "without_fix": [{"teams": {"dev": ["host:web1"]}}],
            }
        )
    )
    head = headline(path)
    assert head[0].startswith("Needs action: 1 fix(es)") and "; 1 P1/P2 or KEV" in head[0]
    assert "2 fix(es) close 9 finding(s)" in head[1] and "2027-01-01 12:13 UTC" in head[1]
    assert "1 fix(es) close 3 finding(s)" in headline(path, "dev")[1]
    assert render(stats, 5, head).splitlines()[0] == head[0]


def test_looped_round_waits_for_dependency_track(monkeypatch):
    """After a reboot DT resets connections until its API server listens (2027-01-01)."""
    from vulnflow.__main__ import _wait_for_dt

    clock = [0.0]
    monkeypatch.setattr("time.monotonic", lambda: clock[0])
    monkeypatch.setattr("time.sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    up_at = 40.0

    def transport(method, url, headers, body, timeout):
        assert (method, url) == ("GET", "http://dt.test/api/version")
        if clock[0] < up_at:
            raise ConnectionResetError(104, "Connection reset by peer")
        return Response(200, b"{}", {})

    dt = DependencyTrack("http://dt.test", "k", transport=transport)
    assert _wait_for_dt(dt) is True
    assert up_at <= clock[0] < up_at + 15
    clock[0], up_at = 0.0, 10_000.0
    assert _wait_for_dt(dt, limit=60) is False  # gives up: the round runs and reports it
    assert 60 <= clock[0] < 80


class FakePortfolio:
    """Stateful fake of the DT endpoints `prune` uses: projects by tag, findings (with and
    without suppressed), analysis GET/PUT, project PATCH, the FPF export and the metrics
    refreshes (recorded in `calls`)."""

    def __init__(
        self, projects: list[dict], findings: dict[str, list[dict]], properties: dict | None = None
    ):
        self.projects = {p["uuid"]: p for p in projects}
        self.findings = findings  # project uuid -> findings (analysis in "analysis")
        self.properties = properties or {}  # component uuid -> DT property list
        self.named: dict[tuple[str, str], list[dict]] = {}  # (project, name) -> components
        self.components: dict[str, list[dict]] = {}  # project uuid -> all its components
        self.analyses: dict[tuple[str, str, str], dict] = {}
        self.calls: list[tuple[str, str]] = []

    def __call__(self, method, url, headers, body, timeout):
        from urllib.parse import parse_qs, urlsplit

        u = urlsplit(url)
        path, q = u.path.removeprefix("/"), {k: v[0] for k, v in parse_qs(u.query).items()}
        self.calls.append((method, path))

        def ok(obj):
            return Response(200, json.dumps(obj).encode(), {})

        if method == "GET" and path.startswith("api/v1/metrics/") and path.endswith("/refresh"):
            return Response(200, b"", {})
        if path.startswith("api/v1/project/tag/"):
            tag = path.rsplit("/", 1)[1]
            return ok([p for p in self.projects.values() if any(t["name"] == tag for t in p["tags"])])
        if method == "PATCH" and path.startswith("api/v1/project/"):
            self.projects[path.rsplit("/", 1)[1]].update(json.loads(body))
            return ok({})
        if path.endswith("/export"):
            uuid = path.split("/")[-2]
            return ok({"version": "1.2", "project": {"uuid": uuid}, "findings": self.findings[uuid]})
        if path.startswith("api/v1/component/") and path.endswith("/property"):
            got = self.properties.get(path.split("/")[3], [])
            if got is None:  # replaced by an upload since the findings were listed
                return Response(404, b"The component could not be found.", {})
            return ok(got)
        if path == "api/v1/component/identity":
            return ok(self.named.get((q["project"], q["name"]), []))
        if path.startswith("api/v1/component/project/"):
            return ok(self.components.get(path.rsplit("/", 1)[1], []))
        if path.startswith("api/v1/finding/project/"):
            fs = self.findings[path.rsplit("/", 1)[1]]
            if q.get("suppressed") != "true":
                fs = [f for f in fs if not f["analysis"].get("isSuppressed")]
            return ok(fs)
        if path == "api/v1/analysis" and method == "GET":
            k = (q["project"], q["component"], q["vulnerability"])
            return ok(self.analyses[k]) if k in self.analyses else Response(404, b"", {})
        if path == "api/v1/analysis" and method == "PUT":
            b = json.loads(body)
            k = (b["project"], b["component"], b["vulnerability"])
            self.analyses[k] = {
                "analysisState": b["analysisState"],
                "analysisJustification": b.get("analysisJustification"),
                "analysisResponse": b.get("analysisResponse"),
                "isSuppressed": b["isSuppressed"],
                "analysisComments": [{"comment": b["comment"]}],
            }
            for f in self.findings[b["project"]]:
                if (f["component"]["uuid"], f["vulnerability"]["uuid"]) == k[1:]:
                    f["analysis"] = {"state": b["analysisState"], "isSuppressed": b["isSuppressed"]}
            return ok(self.analyses[k])
        raise AssertionError(f"unexpected {method} {url}")


def test_prune_carries_decisions_deactivates_stale_and_reactivates_rollbacks(inv):
    from vulnflow.prune import prune

    now = 1_800_000_000.0
    hours = 3600 * 1000  # lastBomImport is epoch milliseconds

    def proj(uuid, name, version, tags, age_h, active=True, inactive_h=None):
        return {
            "uuid": uuid,
            "name": name,
            "version": version,
            "active": active,
            "tags": [{"name": t} for t in tags],
            "lastBomImport": None if age_h is None else int(now * 1000 - age_h * hours),
            # DT sets inactiveSince when a project is deactivated
            "inactiveSince": None if inactive_h is None else int(now * 1000 - inactive_h * hours),
        }

    box = "pkg:generic/busybox@1.34.1"

    def f(proj_uuid, comp, purl, cve, state="", suppressed=False):
        return {
            "component": {"uuid": f"{proj_uuid}-{comp}", "name": comp, "version": "x", "purl": purl},
            "vulnerability": {"uuid": f"V-{cve}", "vulnId": cve},
            "analysis": {"state": state, "isSuppressed": suppressed} if state else {},
        }

    c = ["kind-container", "team-dev", "host-h1"]
    projects = [
        proj("old", "container:searxng", "v1", c, 72),  # superseded for 3 days
        proj("new", "container:searxng", "v2", c, 1),
        proj("ng1", "container:nginx", "1.30", c, 1, active=False, inactive_h=48),  # rolled back to
        proj("ng2", "container:nginx", "1.31", c, 24),  # newer tag, seen yesterday: kept
        # runs next to 1.30, deactivated while the host was offline, uploaded again: back
        proj("ng0", "container:nginx", "1.29", c, 2, active=False, inactive_h=30),
        # retired early (by hand) an hour ago and not uploaded since: stays retired
        proj("ng9", "container:nginx", "1.28", c, 6, active=False, inactive_h=1),
        # no inactiveSince (older DT): only the newest of a group comes back
        proj("rd0", "container:redis", "7", c, 1, active=False),
        proj("rd1", "container:redis", "8", c, 0.5),
        proj("h2", "host:h2", "debian-13", ["kind-host", "team-sysadm"], 8 * 24),  # gone a week
        proj("man", "manual", "1", ["team-dev"], 500),  # not an agent project: untouched
        proj("nev", "container:never", "1", c, None),  # never uploaded: untouched
    ]
    findings = {
        "old": [
            f("old", "busybox", box, "CVE-1", "NOT_AFFECTED", True),
            f("old", "busybox", box, "CVE-2", "IN_TRIAGE"),  # not a decision to carry
        ],
        "new": [
            f("new", "busybox", box, "CVE-1"),  # same build, untriaged: gets the decision
            f("new", "busybox", box, "CVE-2"),
            f("new", "busybox2", "pkg:generic/busybox@1.37.0", "CVE-1"),  # other build: no
        ],
        "ng0": [],
        "ng9": [],
        "rd0": [],
        "rd1": [],
        "ng1": [],
        "ng2": [],
        "h2": [],
        "man": [],
        "nev": [],
    }
    fake = FakePortfolio(projects, findings)
    fake.analyses[("old", "old-busybox", "V-CVE-1")] = {
        "analysisState": "NOT_AFFECTED",
        "analysisJustification": "CODE_NOT_PRESENT",
        "isSuppressed": True,
        "analysisComments": [
            {"comment": "Analysis: NOT_SET → NOT_AFFECTED"},
            {"comment": "Void patches it (0001, 0002); reviewed 2026-11-24 via vulnflow"},
            {"comment": "Suppressed"},
        ],
    }
    dt = DependencyTrack("http://dt", "k", transport=fake)

    dry = prune(inv, dt, now=now)
    assert [c for c in fake.calls if c[0] != "GET"] == []  # a dry run writes nothing
    assert dry.reactivated == ["dev/container:nginx@1.29", "dev/container:nginx@1.30"]
    assert dry.deactivated == [
        "dev/container:searxng@v1 (newer version uploaded; last 3.0 days ago)",
        "sysadm/host:h2@debian-13 (no upload; last 8.0 days ago)",
    ]
    assert dry.carried == [
        f"dev/container:searxng@v2: {box} CVE-1 <- NOT_AFFECTED from container:searxng@v1"
    ]

    dojo_t = FakeTransport({"POST /api/v2/reimport-scan/": {"statistics": {}}})
    dojo = DefectDojo("http://dd", "t", transport=dojo_t)
    for p in projects:  # the dry run only changed its own copies
        fake.projects[p["uuid"]]["active"] = p["active"]
    fake.projects["ng1"]["active"] = False
    rep = prune(inv, dt, dojo, apply=True, now=now)
    assert rep.errors == [] and rep.carried == dry.carried
    keys = ("old", "new", "ng0", "ng9", "rd0", "rd1", "ng1", "ng2", "h2", "man", "nev")
    assert {u: fake.projects[u]["active"] for u in keys} == {
        "old": False,
        "new": True,
        "ng0": True,
        "ng9": False,
        "rd0": False,
        "rd1": True,
        "ng1": True,
        "ng2": True,
        "h2": False,
        "man": True,
        "nev": True,
    }
    carried = fake.analyses[("new", "new-busybox", "V-CVE-1")]
    assert carried["analysisState"] == "NOT_AFFECTED" and carried["isSuppressed"] is True
    assert carried["analysisJustification"] == "CODE_NOT_PRESENT"
    assert carried["analysisComments"][0]["comment"] == (
        "Carried forward from container:searxng@v1: Void patches it (0001, 0002); "
        "reviewed 2026-11-24; via vulnflow"
    )
    assert ("new", "new-busybox2", "V-CVE-1") not in fake.analyses  # a different build
    assert ("new", "new-busybox", "V-CVE-2") not in fake.analyses  # In Triage is no decision

    # the deactivated ones were closed in DefectDojo first: same product/test, no findings
    posts = [c for c in dojo_t.calls if c[0] == "POST"]
    assert len(posts) == 2
    first = next(c[3] for c in posts if b'name="product_name"\r\n\r\ncontainer:searxng\r\n' in c[3])
    assert b'name="test_title"\r\n\r\nDependency-Track v1\r\n' in first
    assert b'"findings": []' in first and b'name="close_old_findings"\r\n\r\ntrue' in first

    again = prune(inv, dt, dojo, apply=True, now=now)  # idempotent: nothing left to do
    assert not again.changed and again.errors == []


def test_duplicates_keeps_one_finding_per_alias_group_and_respects_triage(inv, tmp_path):
    from datetime import date

    from vulnflow.duplicates import suppress_duplicates

    def finding(comp, vuln_id, severity, aliases=(), kev=False, state="", suppressed=False):
        vuln = {
            "uuid": f"V-{vuln_id}",
            "vulnId": vuln_id,
            "severity": severity,
            "isKev": kev,
            "aliases": [{"cveId": a} for a in aliases],
        }
        analysis = {"state": state, "isSuppressed": suppressed} if state or suppressed else {}
        return {"component": {"uuid": comp, "name": comp}, "vulnerability": vuln, "analysis": analysis}

    projects = [
        {
            "uuid": "p1",
            "name": "container:airflow",
            "version": "1",
            "active": True,
            "tags": [{"name": "team-dev"}],
        },
        {
            "uuid": "p0",
            "name": "container:old",
            "version": "1",
            "active": False,
            "tags": [{"name": "team-dev"}],
        },
    ]
    findings = {
        "p1": [
            # PYSEC is more severe: it is kept, the GHSA is the duplicate
            finding("aiohttp", "GHSA-a", "HIGH", ["CVE-1"]),
            finding("aiohttp", "PYSEC-a", "CRITICAL", ["CVE-1"]),
            # equal severity: GHSA is kept; three ids, linked through the CVE
            finding("jwt", "PYSEC-b", "HIGH", ["CVE-2"]),
            finding("jwt", "GHSA-b", "HIGH", ["CVE-2"]),
            finding("jwt", "CVE-2", "HIGH"),
            # same CVE on another component: a different group
            finding("urllib3", "GHSA-c", "LOW", ["CVE-1"]),
            # somebody decided on one id: the decision is copied to the other
            finding("werkzeug", "GHSA-d", "HIGH", ["CVE-4"], state="NOT_AFFECTED", suppressed=True),
            finding("werkzeug", "PYSEC-d", "HIGH", ["CVE-4"]),
            finding("pip", "CVE-9", "MEDIUM"),  # no alias: alone
            # somebody is looking at one (IN_TRIAGE is no decision): the group is theirs
            finding("requests", "GHSA-e", "MEDIUM", ["CVE-5"], state="IN_TRIAGE"),
            finding("requests", "PYSEC-e", "MEDIUM", ["CVE-5"]),
        ],
        "p0": [finding("x", "GHSA-z", "HIGH", ["CVE-z"]), finding("x", "PYSEC-z", "HIGH", ["CVE-z"])],
    }
    fake = FakePortfolio(projects, findings)
    fake.analyses[("p1", "werkzeug", "V-GHSA-d")] = {
        "analysisState": "NOT_AFFECTED",
        "analysisJustification": "CODE_NOT_REACHABLE",
        "isSuppressed": True,
        "analysisComments": [{"comment": "debugger not enabled; review by 2027-01-31; via vulnflow"}],
    }
    dt = DependencyTrack("http://dt", "k", transport=fake)
    record = tmp_path / "duplicates.json"
    day = date(2026, 11, 27)

    dry = suppress_duplicates(inv, dt, record_path=record, today=day)
    assert [c for c in fake.calls if c[0] != "GET"] == [] and not record.exists()
    assert dry.groups == 4 and dry.errors == []
    assert dry.suppressed == [
        "dev/container:airflow@1: aiohttp GHSA-a duplicate of PYSEC-a",
        "dev/container:airflow@1: jwt CVE-2 duplicate of GHSA-b",
        "dev/container:airflow@1: jwt PYSEC-b duplicate of GHSA-b",
    ]
    assert dry.copied == ["dev/container:airflow@1: werkzeug PYSEC-d <- NOT_AFFECTED from GHSA-d"]
    assert dry.left_alone == ["dev/container:airflow@1: requests GHSA-e, PYSEC-e (GHSA-e is IN_TRIAGE)"]
    assert not any("/finding/project/p0" in c[1] for c in fake.calls)  # inactive

    rep = suppress_duplicates(inv, dt, apply=True, record_path=record, today=day)
    assert rep.suppressed == dry.suppressed and rep.errors == []
    put = fake.analyses[("p1", "aiohttp", "V-GHSA-a")]
    assert put["analysisState"] == "NOT_SET" and put["isSuppressed"] is True
    assert put["analysisComments"][0]["comment"] == (
        "Duplicate of PYSEC-a on this component (aliases: GHSA-a, PYSEC-a); tracked there; via vulnflow"
    )
    assert ("p1", "aiohttp", "V-PYSEC-a") not in fake.analyses
    copy = fake.analyses[("p1", "werkzeug", "V-PYSEC-d")]
    assert (copy["analysisState"], copy["analysisJustification"], copy["isSuppressed"]) == (
        "NOT_AFFECTED",
        "CODE_NOT_REACHABLE",
        True,
    )
    # the review date goes along, so prune reopens both on the same day
    assert copy["analysisComments"][0]["comment"] == (
        "Same vulnerability as GHSA-d (alias): debugger not enabled; review by 2027-01-31; via vulnflow"
    )
    assert json.loads(record.read_text())["p1/aiohttp/V-GHSA-a"] == {
        "keeper": "PYSEC-a",
        "since": "2026-11-27",
    }

    writes = len([c for c in fake.calls if c[0] == "PUT"])
    again = suppress_duplicates(inv, dt, apply=True, record_path=record, today=day)
    assert again.suppressed == again.restored == again.copied == [] and again.errors == []
    assert len([c for c in fake.calls if c[0] == "PUT"]) == writes  # idempotent

    # the GHSA becomes known-exploited: it is kept now, the PYSEC is the duplicate
    findings["p1"][0]["vulnerability"]["isKev"] = True
    swap = suppress_duplicates(inv, dt, apply=True, record_path=record, today=day)
    assert swap.restored == ["dev/container:airflow@1: aiohttp GHSA-a kept open again"]
    assert swap.suppressed == ["dev/container:airflow@1: aiohttp PYSEC-a duplicate of GHSA-a"]
    assert fake.analyses[("p1", "aiohttp", "V-GHSA-a")]["isSuppressed"] is False

    # somebody unsuppresses a duplicate: that group is theirs from now on
    fake.findings["p1"][2]["analysis"] = {"state": "NOT_SET", "isSuppressed": False}  # PYSEC-b
    hands_off = suppress_duplicates(inv, dt, apply=True, record_path=record, today=day)
    assert "dev/container:airflow@1: jwt CVE-2, GHSA-b, PYSEC-b (a duplicate was unsuppressed)" in (
        hands_off.left_alone
    )
    assert hands_off.suppressed == []

    # lost record: duplicates suppressed by vulnflow are recognised by their comment and not
    # rewritten; the override is forgotten (documented), so PYSEC-b is suppressed again
    record.unlink()
    writes = len([c for c in fake.calls if c[0] == "PUT"])
    fresh = suppress_duplicates(inv, dt, apply=True, record_path=record, today=day)
    assert fresh.restored == [] and fresh.errors == []
    assert fresh.suppressed == ["dev/container:airflow@1: jwt PYSEC-b duplicate of GHSA-b"]
    assert len([c for c in fake.calls if c[0] == "PUT"]) == writes + 1
    assert set(json.loads(record.read_text())) == {
        "p1/aiohttp/V-PYSEC-a",
        "p1/jwt/V-CVE-2",
        "p1/jwt/V-PYSEC-b",
    }
    # suppressed by somebody without a state or comment: the group is theirs
    fake.findings["p1"][7]["analysis"] = {"state": "", "isSuppressed": True}  # PYSEC-d
    fake.findings["p1"][6]["analysis"] = {}  # GHSA-d back to untriaged
    by_hand = suppress_duplicates(inv, dt, record_path=record, today=day)
    assert "dev/container:airflow@1: werkzeug GHSA-d, PYSEC-d (PYSEC-d suppressed by hand)" in (
        by_hand.left_alone
    )


def test_triage_rules_config_is_strict(inv, tmp_path):
    from datetime import date

    from vulnflow.config import _triage_rules

    today = date(2026, 11, 27)
    ok = {
        "vulnerabilities": ["PYSEC-2023-314"],
        "component": "apache-airflow",
        "reason": "sqoop provider  not installed",
        "review_by": date(2027, 5, 27),
        "justification": "CODE_NOT_PRESENT",
        "projects": ["container:opencve-airflow-*"],
        "teams": ["dev"],
    }
    (rule,) = _triage_rules({"sqoop": ok}, inv.teams, "m.toml", today).values()
    assert (rule.state, rule.reason, rule.allow_kev) == (
        "NOT_AFFECTED",
        "sqoop provider not installed",
        False,
    )

    def refused(change: dict, message: str) -> None:
        bad = {**ok, **change}
        bad = {k: v for k, v in bad.items() if v is not None}
        with pytest.raises(SystemExit, match=message):
            _triage_rules({"r": bad}, inv.teams, "m.toml", today)

    refused({"reason": None}, "reason required")
    refused({"review_by": None}, "review_by required")
    refused({"review_by": "2027-05-27"}, "TOML date")
    refused({"review_by": date(2028, 1, 1)}, "more than 366 days")
    refused({"state": "RESOLVED"}, "state must be one of")
    refused({"justification": "BECAUSE"}, "justification goes with")
    refused({"state": "EXPLOITABLE", "justification": None}, "needs response")
    refused({"response": "WILL_NOT_FIX"}, "needs response")  # only EXPLOITABLE takes one
    refused({"teams": ["nobody"]}, "unknown teams")
    refused({"versions": "2.10.4"}, "list of non-empty strings")
    refused({"component_name": "x"}, "takes only")
    accepted = {**ok, "state": "EXPLOITABLE", "response": "CAN_NOT_FIX", "justification": None}
    accepted = {k: v for k, v in accepted.items() if v is not None}
    assert _triage_rules({"r": accepted}, inv.teams, "m.toml", today)["r"].response == "CAN_NOT_FIX"


def test_triage_rules_close_matching_findings_unattended(inv, tmp_path):
    from datetime import date

    from vulnflow.config import TriageRule
    from vulnflow.report import rule_closures_section
    from vulnflow.rules import apply_rules

    def finding(comp, version, vuln_id, aliases=(), kev=False, state=""):
        vuln = {
            "uuid": f"V-{vuln_id}",
            "vulnId": vuln_id,
            "isKev": kev,
            "aliases": [{"cveId": a} for a in aliases],
        }
        comp = {"uuid": f"{comp}-{version}", "name": comp, "version": version}
        return {"component": comp, "vulnerability": vuln, "analysis": {"state": state} if state else {}}

    def project(uuid, name, team="dev"):
        return {
            "uuid": uuid,
            "name": name,
            "version": "latest",
            "active": True,
            "tags": [{"name": f"team-{team}"}],
        }

    projects = [
        project("w", "container:opencve-airflow-worker"),
        project("s", "container:opencve-airflow-scheduler"),
        project("o", "container:other-airflow"),
    ]
    findings = {
        "w": [
            finding("apache-airflow", "2.10.4", "PYSEC-2023-314"),
            # the GHSA of the same issue: matched through the CVE alias
            finding("Apache-Airflow", "2.10.4", "GHSA-x", aliases=["CVE-2023-1"]),
            finding("apache-airflow", "2.10.4", "PYSEC-other"),  # other vulnerability
            finding("gitpython", "3.1.44", "PYSEC-2023-314"),  # other component
        ],
        "s": [
            finding("apache-airflow", "2.10.4", "PYSEC-2023-314", state="IN_TRIAGE"),  # somebody's
            finding("apache-airflow", "2.10.4", "CVE-2023-1", kev=True),  # KEV: skipped
        ],
        "o": [finding("apache-airflow", "2.10.4", "PYSEC-2023-314")],  # project pattern: no
    }
    fake = FakePortfolio(projects, findings)
    dt = DependencyTrack("http://dt", "k", transport=fake)
    today = date(2026, 11, 27)
    rules = {
        "airflow-sqoop": TriageRule(
            name="airflow-sqoop",
            vulnerabilities=["PYSEC-2023-314", "CVE-2023-1"],
            component="apache-airflow",
            reason="apache-airflow-providers-sqoop is not installed",
            review_by=date(2027, 5, 27),
            justification="CODE_NOT_PRESENT",
            projects=["container:opencve-airflow-*"],
        ),
        "old": TriageRule(
            name="old",
            vulnerabilities=["PYSEC-other"],
            component="apache-airflow",
            reason="x",
            review_by=date(2026, 11, 1),
        ),
        "nothing": TriageRule(
            name="nothing",
            vulnerabilities=["CVE-0"],
            component="zlib",
            reason="x",
            review_by=date(2027, 1, 1),
        ),
    }
    ledger = tmp_path / "ignored.jsonl"

    dry = apply_rules(inv, dt, rules, ledger=ledger, today=today)
    assert [c for c in fake.calls if c[0] != "GET"] == [] and not ledger.exists()
    worker, scheduler = (
        "dev/container:opencve-airflow-worker@latest",
        "dev/container:opencve-airflow-scheduler@latest",
    )
    assert dry.written == [
        f"{worker}: Apache-Airflow GHSA-x <- NOT_AFFECTED (airflow-sqoop)",
        f"{worker}: apache-airflow PYSEC-2023-314 <- NOT_AFFECTED (airflow-sqoop)",
    ]
    assert dry.kev_skipped == [f"{scheduler}: apache-airflow CVE-2023-1 (airflow-sqoop)"]
    assert dry.expired == ["old (review by 2026-11-01)"] and dry.unused == ["nothing"]
    # vulnflow's KEV catalog counts too (VulnCheck KEV here), through the CVE alias
    vc = apply_rules(
        inv, dt, rules, ledger=ledger, today=today, kev={"CVE-2023-1": {"kevSource": "VulnCheck"}}
    )
    assert vc.written == [f"{worker}: apache-airflow PYSEC-2023-314 <- NOT_AFFECTED (airflow-sqoop)"]
    assert sorted(vc.kev_skipped) == [
        f"{scheduler}: apache-airflow CVE-2023-1 (airflow-sqoop)",
        f"{worker}: apache-airflow GHSA-x (airflow-sqoop)",
    ]

    rep = apply_rules(inv, dt, rules, apply=True, ledger=ledger, today=today)
    assert rep.errors == [] and len(rep.written) == 2
    assert (
        rep.kept
        == dry.kept
        == [f"{scheduler}: apache-airflow PYSEC-2023-314 is IN_TRIAGE (airflow-sqoop)"]
    )
    a = fake.analyses[("w", "apache-airflow-2.10.4", "V-PYSEC-2023-314")]
    assert (a["analysisState"], a["analysisJustification"], a["isSuppressed"]) == (
        "NOT_AFFECTED",
        "CODE_NOT_PRESENT",
        True,
    )
    assert a["analysisComments"][0]["comment"] == (
        "apache-airflow-providers-sqoop is not installed; rule triage.airflow-sqoop; "
        "review by 2027-05-27; reviewed 2026-11-27 via vulnflow"
    )
    assert ("w", "apache-airflow-2.10.4", "V-PYSEC-other") not in fake.analyses  # expired rule

    again = apply_rules(inv, dt, rules, apply=True, ledger=ledger, today=today)
    assert again.written == [] and again.errors == []  # suppressed now: no longer open

    sec, newest = rule_closures_section(ledger.read_text().splitlines(), "", ["old"])
    assert sec.notable and newest
    text = sec.text()
    assert "`airflow-sqoop`" in text and "apache-airflow PYSEC-2023-314" in text and "`old`" in text
    later, _ = rule_closures_section(ledger.read_text().splitlines(), newest)
    assert "None." in later.text() and not later.notable


def test_prune_retires_what_the_hosts_last_scan_did_not_upload(inv):
    from vulnflow.prune import prune

    now = 1_800_000_000.0
    hour = 3600 * 1000  # lastBomImport is epoch milliseconds

    def proj(uuid, name, version, tags, age_h, active=True, inactive_h=None):
        return {
            "uuid": uuid,
            "name": name,
            "version": version,
            "active": active,
            "tags": [{"name": t} for t in tags],
            "lastBomImport": int(now * 1000 - age_h * hour),
            "inactiveSince": None if inactive_h is None else int(now * 1000 - inactive_h * hour),
        }

    on_h1 = ["kind-container", "team-dev", "host-h1"]
    projects = [
        proj("h1", "host:h1", "debian-13", ["kind-host", "team-sysadm"], 2),  # agent ran 2 h ago
        proj("same", "container:nginx", "1.31", on_h1, 2.05),  # same run, minutes apart: kept
        proj("gone", "container:airflow", "latest", on_h1, 26),  # not in the last run: retired
        # back in the last run after being retired by an earlier one
        proj("back", "container:redis", "8", on_h1, 2, active=False, inactive_h=20),
        # a host whose own project is older than its containers (host scan failed): kept
        proj("h2", "host:h2", "debian-13", ["kind-host", "team-sysadm"], 30),
        proj("c2", "container:app", "1", ["kind-container", "team-dev", "host-h2"], 3),
        # no host project at all: only the old 7-day rule
        proj("c3", "container:app", "1", ["kind-container", "team-dev", "host-h3"], 50),
    ]
    fake = FakePortfolio(projects, {p["uuid"]: [] for p in projects})
    dt = DependencyTrack("http://dt", "k", transport=fake)

    dry = prune(inv, dt, now=now)
    assert dry.deactivated == [
        "dev/container:airflow@latest (not in the host's last scan, 2.0 h ago; last 1.1 days ago)"
    ]
    assert dry.reactivated == ["dev/container:redis@8"]

    dojo_t = FakeTransport({"POST /api/v2/reimport-scan/": {"statistics": {}}})
    rep = prune(inv, dt, DefectDojo("http://dd", "t", transport=dojo_t), apply=True, now=now)
    assert rep.errors == []
    assert {u: fake.projects[u]["active"] for u in ("same", "gone", "back", "c2", "c3")} == {
        "same": True,
        "gone": False,
        "back": True,
        "c2": True,
        "c3": True,
    }
    posts = [c for c in dojo_t.calls if c[0] == "POST"]
    assert len(posts) == 1 and b"container:airflow" in posts[0][3]  # closed in DefectDojo first


def test_prune_judges_containers_by_the_hosts_last_container_run(inv):
    """containers_as = "root": a root instance uploads the containers, the user's instance
    `host:<h>` and code paths, each at its own time. A later `host:<h>` upload (the user's
    instance started by hand) must not retire the containers."""
    from vulnflow.prune import prune

    now = 1_800_000_000.0
    hour = 3600 * 1000

    def proj(uuid, name, version, tags, age_h):
        return {
            "uuid": uuid,
            "name": name,
            "version": version,
            "active": True,
            "tags": [{"name": t} for t in tags],
            "lastBomImport": int(now * 1000 - age_h * hour),
            "inactiveSince": None,
        }

    box = ["kind-container", "team-dev", "host-h4"]
    code = ["kind-code", "team-dev", "host-h4"]
    projects = [
        proj("h4", "host:h4", "debian-13", ["kind-host", "team-sysadm"], 0.5),  # started by hand
        proj("proxy", "container:localhost/proxy", "latest", box, 3.5),  # root run, 3.5 h ago
        proj("worker", "container:localhost/worker", "latest", box, 3.45),
        proj("removed", "container:grafana", "13.3.1", box, 27.5),  # not in the root run
        proj("app", "code:app", "1", code, 0.52),  # the user's run: kept
        proj("dropped", "code:old", "1", code, 3.5),  # not in the user's run
    ]
    fake = FakePortfolio(projects, {p["uuid"]: [] for p in projects})
    dt = DependencyTrack("http://dt", "k", transport=fake)

    rep = prune(inv, dt, now=now)
    assert rep.errors == []
    assert sorted(rep.deactivated) == [
        "dev/code:old@1 (not in the host's last scan, 0.5 h ago; last 0.1 days ago)",
        "dev/container:grafana@13.3.1 (not in the host's last scan, 3.5 h ago; last 1.1 days ago)",
    ]


def test_set_active_accepts_dt_304_only_when_the_project_changed():
    from vulnflow.net import HttpError

    state = {"active": True}

    def route(applied):
        def patch(m, url, h, b):
            if applied:
                state.update(json.loads(b))
            return Response(304, b"", {})  # what DT 5.2.2 answered, applied or not

        return patch

    def get(m, url, h, b):
        return Response(200, json.dumps({"uuid": "p1", **state}).encode(), {})

    t = FakeTransport({"PATCH /api/v1/project/p1": route(True), "GET /api/v1/project/p1": get})
    DependencyTrack("http://dt", "k", transport=t).set_active("p1", False)
    assert state["active"] is False
    assert [(c[0], c[1]) for c in t.calls] == [
        ("PATCH", "http://dt/api/v1/project/p1"),
        ("GET", "http://dt/api/v1/project/p1"),
    ]

    state["active"] = True
    t = FakeTransport({"PATCH /api/v1/project/p1": route(False), "GET /api/v1/project/p1": get})
    with pytest.raises(HttpError):
        DependencyTrack("http://dt", "k", transport=t).set_active("p1", False)


def test_prune_keeps_sbom_property_decisions_in_their_project(inv):
    """Security audit 2026-12-08, findings 1 and 4: a decision go-reach or brew-backports
    made from an SBOM property is about that upload's binary: never carried to another
    version, and a copy made before (or an original outside an agent project) reopens."""
    from vulnflow.prune import prune

    now = 1_800_000_000.0
    c = [{"name": t} for t in ("kind-container", "team-dev", "host-h1")]
    projects = [
        {"uuid": u, "name": "container:app", "version": v, "active": True, "tags": c,
         "lastBomImport": int(now * 1000 - h * 3600 * 1000)}
        for u, v, h in (("v1", "1+h1", 2), ("v2", "2+h1", 1))
    ]  # fmt: skip

    def f(p, cve, suppressed=False):
        return {
            "component": {"uuid": f"{p}-lib", "name": "golang.org/x/text", "version": "v0.3.0",
                          "purl": "pkg:golang/golang.org/x/text@v0.3.0"},
            "vulnerability": {"uuid": f"V-{cve}", "vulnId": cve},
            "analysis": {"state": "NOT_AFFECTED", "isSuppressed": True} if suppressed else {},
        }  # fmt: skip

    def fresh() -> FakePortfolio:
        fake = FakePortfolio(
            [dict(p) for p in projects],
            {
                "v1": [f("v1", "GO-1", True), f("v1", "GO-2", True), f("v1", "CVE-P", True)],
                "v2": [f("v2", "GO-1"), f("v2", "GO-2"), f("v2", "CVE-P")],
            },
        )
        go = (
            "govulncheck v1.10.0 db 2026-11-24: GO-2020-0015 no vulnerable package of "
            "golang.org/x/text is in the binary; automatic, dt2dojo; reviewed 2026-12-02 via vulnflow"
        )
        for vid, comment in (
            ("GO-1", go),  # go-reach's own
            ("GO-2", f"Carried forward from container:app@0+h1: {go}; via vulnflow"),  # old copy
            ("CVE-P", "Not used in our build; reviewed 2026-12-01 via vulnflow"),  # a person's
        ):
            fake.analyses[("v1", "v1-lib", f"V-{vid}")] = {
                "analysisState": "NOT_AFFECTED",
                "analysisJustification": "CODE_NOT_PRESENT",
                "isSuppressed": True,
                "analysisComments": [{"comment": comment}],
            }
        return fake

    fake = fresh()
    dt = DependencyTrack("http://dt", "k", transport=fake)
    rep = prune(inv, dt, apply=True, now=now, trusted=lambda name, version: True)
    assert rep.errors == []
    # only the person's decision goes to version 2
    assert rep.carried == [
        "dev/container:app@2+h1: pkg:golang/golang.org/x/text@v0.3.0 CVE-P <- NOT_AFFECTED "
        "from container:app@1+h1"
    ]
    assert rep.claims_reopened == [
        "dev/container:app@1+h1: pkg:golang/golang.org/x/text@v0.3.0 GO-2 (a copy)"
    ]
    assert fake.analyses[("v1", "v1-lib", "V-GO-1")]["isSuppressed"]  # go-reach's, in place
    reopened = fake.analyses[("v1", "v1-lib", "V-GO-2")]
    assert (reopened["analysisState"], reopened["isSuppressed"]) == ("NOT_SET", False)
    assert ("v2", "v2-lib", "V-GO-1") not in fake.analyses

    # not an agent's project: the property was only the uploader's claim, the original goes too
    fake = fresh()
    dt = DependencyTrack("http://dt", "k", transport=fake)
    rep = prune(inv, dt, now=now, trusted=lambda name, version: False)
    assert [x.split(": ", 1)[1] for x in rep.claims_reopened] == [
        "pkg:golang/golang.org/x/text@v0.3.0 GO-1 (not an agent's project)",
        "pkg:golang/golang.org/x/text@v0.3.0 GO-2 (a copy)",
    ]
    assert [m for m, _ in fake.calls if m != "GET"] == []  # a dry run writes nothing
    # without machines.toml: copies only, originals stay
    rep = prune(inv, dt, now=now)
    assert [x.split(": ", 1)[1] for x in rep.claims_reopened] == [
        "pkg:golang/golang.org/x/text@v0.3.0 GO-2 (a copy)"
    ]


def test_prune_carries_accepted_risks_and_lifts_them_after_the_review_date(inv):
    from vulnflow.prune import prune

    now = 1_800_000_000.0  # 2027-01-15
    c = [{"name": t} for t in ("kind-container", "team-dev", "host-h1")]
    projects = [
        {
            "uuid": u,
            "name": "container:app",
            "version": v,
            "active": True,
            "tags": c,
            "lastBomImport": int(now * 1000 - h * 3600 * 1000),
        }
        for u, v, h in (("v1", "1", 2), ("v2", "2", 1))
    ]

    def f(p, cve, state="", suppressed=False):
        return {
            "component": {
                "uuid": f"{p}-lib",
                "name": "lib",
                "version": "1",
                "purl": "pkg:generic/lib@1",
            },
            "vulnerability": {"uuid": f"V-{cve}", "vulnId": cve},
            "analysis": {"state": state, "isSuppressed": suppressed} if state else {},
        }

    fake = FakePortfolio(
        projects,
        {
            "v1": [
                f("v1", "CVE-A", "EXPLOITABLE", True),  # accepted risk, review in 2099: carried
                f("v1", "CVE-B", "EXPLOITABLE", True),  # exploitable, response UPDATE: no
                f("v1", "CVE-C", "NOT_AFFECTED", True),  # review date passed: shown again
            ],
            "v2": [f("v2", "CVE-A"), f("v2", "CVE-B"), f("v2", "CVE-C")],
        },
    )

    def analysis(state, response, comment):
        return {
            "analysisState": state,
            "analysisResponse": response,
            "analysisJustification": None,
            "isSuppressed": True,
            "analysisComments": [{"comment": "Analysis: NOT_SET → " + state}, {"comment": comment}],
        }

    fake.analyses[("v1", "v1-lib", "V-CVE-A")] = analysis(
        "EXPLOITABLE",
        "WILL_NOT_FIX",
        "No upstream fix; review by 2099-01-01; reviewed 2027-01-10 via vulnflow",
    )
    fake.analyses[("v1", "v1-lib", "V-CVE-B")] = analysis("EXPLOITABLE", "UPDATE", "update next week")
    fake.analyses[("v1", "v1-lib", "V-CVE-C")] = analysis(
        "NOT_AFFECTED", None, "Not used; review by 2026-12-31; reviewed 2026-06-01 via vulnflow"
    )
    dt = DependencyTrack("http://dt", "k", transport=fake)

    dry = prune(inv, dt, now=now)
    assert [m for m, _ in fake.calls if m != "GET"] == []
    assert dry.carried == [
        "dev/container:app@2: pkg:generic/lib@1 CVE-A <- EXPLOITABLE/WILL_NOT_FIX from container:app@1"
    ]
    assert dry.reopened == [
        "dev/container:app@1: pkg:generic/lib@1 CVE-C (NOT_AFFECTED, review by 2026-12-31)"
    ]

    rep = prune(inv, dt, apply=True, now=now)
    assert rep.errors == [] and rep.carried == dry.carried and rep.reopened == dry.reopened
    copy = fake.analyses[("v2", "v2-lib", "V-CVE-A")]
    assert (copy["analysisState"], copy["analysisResponse"], copy["isSuppressed"]) == (
        "EXPLOITABLE",
        "WILL_NOT_FIX",
        True,
    )
    assert copy["analysisComments"][0]["comment"] == (
        "Carried forward from container:app@1: No upstream fix; review by 2099-01-01; "
        "reviewed 2027-01-10; via vulnflow"
    )
    reopened = fake.analyses[("v1", "v1-lib", "V-CVE-C")]
    assert (reopened["analysisState"], reopened["isSuppressed"]) == ("NOT_AFFECTED", False)
    assert reopened["analysisComments"][-1]["comment"] == (
        "Review date 2026-12-31 passed: shown again; via vulnflow"
    )
    assert ("v2", "v2-lib", "V-CVE-B") not in fake.analyses
    assert ("v2", "v2-lib", "V-CVE-C") not in fake.analyses  # an expired decision is not carried
    assert not prune(inv, dt, apply=True, now=now).changed


def test_ignore_records_accepted_risks_with_a_review_date(tmp_path):
    from datetime import date

    from vulnflow.net import Http
    from vulnflow.triage import apply_ignores, load_review, review_date

    row = {
        "team": "dev",
        "project": "app",
        "project_uuid": "P1",
        "component": "lib",
        "component_uuid": "C1",
        "vuln_id": "CVE-1",
        "vuln_uuid": "V1",
        "reason": "No fix upstream, not reachable from outside",
    }
    f = tmp_path / "review.json"
    f.write_text(json.dumps([row]), encoding="utf-8")
    items = load_review(f, today=date(2026, 11, 24), review_by=date(2027, 3, 1))
    assert items[0].comment == (
        "No fix upstream, not reachable from outside; review by 2027-03-01; "
        "reviewed 2026-11-24 via vulnflow"
    )
    assert review_date(items[0].comment) == date(2027, 3, 1) and review_date("no date") is None

    t = FakeTransport({"GET /api/v1/analysis": Response(404, b"{}", {}), "PUT /api/v1/analysis": {}})
    http = Http("http://dt", transport=t)
    with pytest.raises(ValueError, match="accepted risk"):
        apply_ignores(http, items, "EXPLOITABLE")  # an accepted risk needs a response
    written, _, _, errs = apply_ignores(http, items, "EXPLOITABLE", response="WILL_NOT_FIX")
    assert errs == [] and len(written) == 1
    body = json.loads(next(c for c in t.calls if c[0] == "PUT")[3])
    assert (body["analysisState"], body["analysisResponse"], body["isSuppressed"]) == (
        "EXPLOITABLE",
        "WILL_NOT_FIX",
        True,
    )


def test_debian_version_order_matches_dpkg():
    from vulnflow.debver import compare

    older_first = [
        ("1.0~~", "1.0~"),
        ("1.0~", "1.0"),
        ("1.0~rc1", "1.0"),
        ("1.0", "1.0+b1"),
        ("1.0", "1.0a"),
        ("1.9", "1.10"),
        ("1.0", "1.0-1"),
        ("1.0-1~bpo12+1", "1.0-1"),
        ("1.0-1", "1.0-1+b1"),
        ("5.36.0-7+deb12u4", "5.36.0-7+deb12u5"),
        ("5.36.0-7+deb12u4", "5.36.0-7+deb12u10"),
        ("2.0", "1:1.0"),
    ]
    for a, b in older_first:
        assert compare(a, b) == -1 and compare(b, a) == 1, (a, b)
    assert compare("1.00", "1.0") == 0 and compare("0:1.0", "1.0") == 0


def test_debian_fix_actions_and_ignore_comment(inv, tmp_path):
    from datetime import date

    from vulnflow.debian import DebianTracker, debian_findings, fix_action, installed_version
    from vulnflow.triage import load_review

    assert (
        installed_version("pkg:deb/debian/libssl3t64@3.5.4-1?upstream=openssl%403.5.4-2", "3.5.4-1")
        == "3.5.4-2"
    )
    assert installed_version("pkg:deb/debian/acl@2.3", "2.3") == "2.3"
    assert fix_action("1.0-1", "resolved", "1.0-2") == "update"
    assert fix_action("1.0-2", "resolved", "1.0-2") == "fixed"
    assert fix_action("1.0-3", "resolved", "1.0-2") == "fixed"
    assert fix_action("1.0-1", "resolved", "0") == "fixed"  # never affected
    assert fix_action("1.0-1", "open", "") == "no-fix"
    assert fix_action("1.0-1", "resolved", "") == "unknown"
    assert fix_action("2.0-1", "resolved", "1:1.0-1") == "unknown"  # epoch on one side only
    assert fix_action("", "resolved", "1.0") == "unknown"

    def finding(cve, ver):
        purl = f"pkg:deb/debian/perl@{ver}?distro=debian-12"
        return {
            "component": {"name": "perl", "version": ver, "purl": purl, "uuid": "c-perl"},
            "vulnerability": {"source": "NVD", "vulnId": cve, "severity": "HIGH", "uuid": f"v-{cve}"},
            "analysis": {},
        }

    doc = {
        "perl": {
            "CVE-2024-1": {
                "releases": {
                    "bookworm": {
                        "status": "resolved",
                        "urgency": "medium",
                        "fixed_version": "5.36.0-7+deb12u5",
                    }
                }
            },
            "CVE-2024-2": {
                "releases": {
                    "bookworm": {
                        "status": "resolved",
                        "urgency": "low",
                        "fixed_version": "5.36.0-7+deb12u2",
                    }
                }
            },
            "CVE-2024-3": {"releases": {"bookworm": {"status": "open", "urgency": "unimportant"}}},
        }
    }
    findings = [finding(c, "5.36.0-7+deb12u4") for c in ("CVE-2024-1", "CVE-2024-2", "CVE-2024-3")]

    def dt_route(m, url, h, b):
        if "/project/tag/team-dev" in url:
            return Response(
                200, json.dumps([{"uuid": "p1", "name": "app", "active": True}]).encode(), {}
            )
        if "/project/tag/" in url:
            return Response(200, b"[]", {})
        return Response(200, json.dumps(findings).encode(), {})

    dt = DependencyTrack("http://dt", "k", transport=FakeTransport({"GET /api/v1/": dt_route}))
    tracker = DebianTracker(
        tmp_path, transport=FakeTransport({"GET /tracker/data/json": doc}), min_packages=0
    )
    rows, _, errors = debian_findings(inv, dt, tracker)
    assert errors == []
    assert {r.vuln_id: (r.action, r.installed, r.fixed) for r in rows} == {
        "CVE-2024-1": ("update", "5.36.0-7+deb12u4", "5.36.0-7+deb12u5"),
        "CVE-2024-2": ("fixed", "5.36.0-7+deb12u4", "5.36.0-7+deb12u2"),
        "CVE-2024-3": ("no-fix", "5.36.0-7+deb12u4", ""),
    }

    # a row that is already fixed gets a comment that says why NVD is wrong here
    fixed_row = next(r for r in rows if r.action == "fixed")
    review = tmp_path / "review.json"
    review.write_text(json.dumps([asdict(fixed_row)]), encoding="utf-8")
    comment = load_review(review, today=date(2026, 11, 23))[0].comment
    assert comment == (
        "Debian tracker: fixed in 5.36.0-7+deb12u2, installed 5.36.0-7+deb12u4 is not older in "
        "bookworm, source package perl; reviewed 2026-11-23 via vulnflow"
    )


def test_brew_backports_close_what_homebrew_patched(inv, tmp_path):
    """#190: the agent's vulnflow:homebrew:resolves (from the installed formula) closes the
    findings Homebrew's patches fix; others stay open."""
    from datetime import date

    from vulnflow.brewfix import backports

    def finding(comp, purl, vid, aliases=()):
        return {"component": {"uuid": f"c-{comp}", "name": comp, "version": "1.11.1", "purl": purl},
                "vulnerability": {"uuid": f"v-{vid}", "vulnId": vid,
                                  "aliases": [{"cveId": a} for a in aliases]},
                "analysis": {}}  # fmt: skip

    projects = [{"uuid": "p1", "name": "host:mac", "version": "macos-27", "active": True,
                 "tags": [{"name": "team-sysadm"}]},
                # a CI pipeline's project: its SBOM's properties are the pipeline's claim
                {"uuid": "p2", "name": "tool", "version": "v1", "active": True,
                 "tags": [{"name": "team-sysadm"}]}]  # fmt: skip
    generic = "pkg:generic/libssh2@1.11.1"
    findings = {
        "p1": [
            finding("libssh2", generic, "CVE-2026-66032"),  # resolved
            finding("libssh2", generic, "GHSA-x", aliases=["CVE-2026-66034"]),  # via its alias
            finding("libssh2", generic, "CVE-2026-1"),  # not in the formula: stays open
            finding("wget", "pkg:generic/wget@1.25.0", "CVE-2026-58469"),  # no property
            finding("curl", "pkg:deb/debian/curl@8", "CVE-2026-66032"),  # not Homebrew
        ],
        "p2": [finding("libssh2", generic, "CVE-2026-66032")],
    }
    props = {
        "c-libssh2": [
            {"groupName": "vulnflow", "propertyName": "source", "propertyValue": "homebrew"},
            {"groupName": "vulnflow", "propertyName": "homebrew:revision", "propertyValue": "7"},
            {"groupName": "vulnflow", "propertyName": "homebrew:resolves",
             "propertyValue": "CVE-2026-66032,CVE-2026-66034,OSV-2025-90"},
        ]
    }  # fmt: skip
    fake = FakePortfolio(projects, findings, props)
    dt = DependencyTrack("http://dt", "k", transport=fake)
    ledger = tmp_path / "ignored.jsonl"
    today = date(2026, 12, 1)

    def ours(name, version):  # machines.agent_project
        return name == "host:mac"

    dry = backports(inv, dt, trusted=ours, ledger=ledger, today=today)
    assert dry.written == [
        "sysadm/host:mac@macos-27: libssh2 CVE-2026-66032 <- NOT_AFFECTED",
        "sysadm/host:mac@macos-27: libssh2 GHSA-x <- NOT_AFFECTED",
    ]
    assert not ledger.exists() and [c for c in fake.calls if c[0] == "PUT"] == []
    # properties are read once per component, only for pkg:generic ones
    assert [c[1] for c in fake.calls if c[1].endswith("/property")] == [
        "api/v1/component/c-libssh2/property",
        "api/v1/component/c-wget/property",
    ]

    assert dry.untrusted == 1  # the CI project's finding: counted, left alone
    rep = backports(inv, dt, trusted=ours, apply=True, ledger=ledger, today=today)
    assert rep.errors == [] and len(rep.written) == 2
    assert ("p2", "c-libssh2", "v-CVE-2026-66032") not in fake.analyses
    a = fake.analyses[("p1", "c-libssh2", "v-GHSA-x")]
    assert (a["analysisState"], a["analysisJustification"]) == ("NOT_AFFECTED", "CODE_NOT_PRESENT")
    assert a["analysisComments"][0]["comment"] == (
        "Homebrew libssh2 1.11.1_7 backports the fix (its formula resolves CVE-2026-66034); "
        "automatic, dt2dojo; reviewed 2026-12-01 via vulnflow"
    )
    assert ("p1", "c-libssh2", "v-CVE-2026-1") not in fake.analyses
    from vulnflow.triage import sbom_claim

    assert sbom_claim(a["analysisComments"][0]["comment"]) == (True, False)  # never carried
    assert len(ledger.read_text().splitlines()) == 2
    assert (
        backports(inv, dt, trusted=ours, apply=True, ledger=ledger, today=today).written == []
    )  # now suppressed


def test_debian_auto_marks_fixed_and_carries_acceptances(inv, tmp_path):
    """#182: a Debian package update is a new DT component. Each round marks what Debian
    fixed, and carries a person's accepted risk only while it still holds."""
    from datetime import date

    from vulnflow.debauto import auto_triage
    from vulnflow.debian import DebianTracker

    new = "5.40.1-6+deb13u2"

    def finding(cve):
        purl = f"pkg:deb/debian/perl@{new}?distro=debian-13"
        return {
            "component": {"name": "perl", "version": new, "purl": purl, "uuid": "c-new"},
            "vulnerability": {"source": "NVD", "vulnId": cve, "severity": "LOW", "uuid": f"v-{cve}"},
            "analysis": {},
        }

    def rel(status, urgency, fixed=""):
        return {"releases": {"trixie": {"status": status, "urgency": urgency, "fixed_version": fixed}}}

    doc = {
        "perl": {
            "CVE-2025-1": rel("resolved", "low", "5.40.1-6+deb13u1"),  # fixed: not affected
            "CVE-2025-2": rel("open", "unimportant"),  # accepted before: carried
            "CVE-2025-3": rel("open", "not yet assigned"),  # was unimportant: more urgent now
            "CVE-2025-4": rel("open", "unimportant"),  # acceptance past its review date
            "CVE-2025-5": rel("open", "unimportant"),  # acceptance reverted
            "CVE-2025-6": rel("open", "unimportant"),  # nobody accepted it
            "CVE-2025-7": rel("resolved", "medium", "5.40.1-6+deb13u3"),  # update available
        }
    }
    projects = [
        {"uuid": "p1", "name": "host:a", "version": "debian-13", "active": True,
         "tags": [{"name": "team-dev"}]},
    ]  # fmt: skip
    fake = FakePortfolio(projects, {"p1": [finding(f"CVE-2025-{i}") for i in range(1, 8)]})
    dt = DependencyTrack("http://dt", "k", transport=fake)
    tracker = DebianTracker(
        tmp_path, transport=FakeTransport({"GET /tracker/data/json": doc}), min_packages=0
    )

    def accepted(cve, urgency, review, op="ignore"):
        return {
            "op": op, "team": "dev", "project": "host:a", "project_uuid": "p1",
            "component": "perl", "version": "5.40.1-6+deb13u1", "component_uuid": "c-old",
            "vuln_id": cve, "vuln_uuid": f"v-{cve}", "state": "EXPLOITABLE",
            "comment": f"Debian tracker: {urgency} (open) in trixie, source package perl; "
            f"review by {review}; reviewed 2026-11-24 via vulnflow",
            "at": "2026-11-24T10:00:00+00:00",
        }  # fmt: skip

    ledger = tmp_path / "ignored.jsonl"
    entries = [
        accepted("CVE-2025-2", "unimportant", "2027-05-24"),
        accepted("CVE-2025-3", "unimportant", "2027-05-24"),
        accepted("CVE-2025-4", "unimportant", "2026-11-30"),
        accepted("CVE-2025-5", "unimportant", "2027-05-24"),
        {**accepted("CVE-2025-5", "unimportant", "2027-05-24"), "op": "revert"},
    ]
    ledger.write_text("".join(json.dumps(e) + "\n" for e in entries), encoding="utf-8")
    today = date(2026, 12, 1)

    dry = auto_triage(inv, dt, tracker, ledger=ledger, today=today)
    assert [c for c in fake.calls if c[0] == "PUT"] == []
    assert dry.written == [
        "dev/host:a@debian-13: perl CVE-2025-1 <- NOT_AFFECTED (fixed)",
        "dev/host:a@debian-13: perl CVE-2025-2 <- EXPLOITABLE (accepted before)",
    ]

    rep = auto_triage(inv, dt, tracker, apply=True, ledger=ledger, today=today)
    assert rep.errors == [] and len(rep.written) == 2
    fixed = fake.analyses[("p1", "c-new", "v-CVE-2025-1")]
    assert (fixed["analysisState"], fixed["analysisJustification"]) == (
        "NOT_AFFECTED",
        "CODE_NOT_PRESENT",
    )
    assert fixed["isSuppressed"]
    assert fixed["analysisComments"][0]["comment"] == (
        "Debian tracker: fixed in 5.40.1-6+deb13u1, installed 5.40.1-6+deb13u2 is not older in "
        "trixie, source package perl; automatic, dt2dojo; reviewed 2026-12-01 via vulnflow"
    )
    carried = fake.analyses[("p1", "c-new", "v-CVE-2025-2")]
    assert (carried["analysisState"], carried["analysisResponse"]) == ("EXPLOITABLE", "CAN_NOT_FIX")
    # same review date as the original, so prune reopens both on the same day
    assert carried["analysisComments"][0]["comment"] == (
        "Debian tracker: unimportant (open) in trixie, source package perl; accepted on "
        "5.40.1-6+deb13u1 (automatic, dt2dojo); review by 2027-05-24; reviewed 2026-12-01 via vulnflow"
    )
    assert set(fake.analyses) == {("p1", "c-new", "v-CVE-2025-1"), ("p1", "c-new", "v-CVE-2025-2")}
    logged = [json.loads(x) for x in ledger.read_text(encoding="utf-8").splitlines()][len(entries) :]
    assert [(e["vuln_id"], e["state"], e.get("justification"), e.get("response")) for e in logged] == [
        ("CVE-2025-1", "NOT_AFFECTED", "CODE_NOT_PRESENT", None),
        ("CVE-2025-2", "EXPLOITABLE", None, "CAN_NOT_FIX"),  # the ledger now keeps these
    ]

    again = auto_triage(inv, dt, tracker, apply=True, ledger=ledger, today=today)
    assert again.written == [] and again.errors == []  # suppressed now: not listed as open


def test_debian_auto_accepts_what_debian_calls_minor(tmp_path, inv):
    """Only with a policy (VULNFLOW_DEBIAN_ACCEPT=1), and never P1/P2, KEV, unassessed,
    triaged or reverted findings."""
    from datetime import date

    from vulnflow.debauto import auto_triage, minor_policy
    from vulnflow.debian import DebianTracker
    from vulnflow.report import rule_closures_section

    version = "5.40.1-6+deb13u2"

    def finding(cve, state="", **vuln):
        purl = f"pkg:deb/debian/perl@{version}?distro=debian-13"
        return {
            "component": {"name": "perl", "version": version, "purl": purl, "uuid": "c-new"},
            "vulnerability": {
                "source": "NVD", "vulnId": cve, "severity": "LOW", "uuid": f"v-{cve}", **vuln,
            },
            "analysis": {"state": state} if state else {},
        }  # fmt: skip

    def rel(urgency="not yet assigned", nodsa="", status="open", fixed=""):
        r = {"status": status, "urgency": urgency, "fixed_version": fixed}
        if nodsa:
            r |= {"nodsa": nodsa, "nodsa_reason": "postponed"}
        return {"releases": {"trixie": r}}

    doc = {
        "perl": {
            "CVE-2026-1": rel(nodsa="Minor issue"),  # accepted
            "CVE-2026-2": rel("unimportant"),  # accepted
            "CVE-2026-3": rel(),  # Debian hasn't assessed it
            "CVE-2026-4": rel("medium", nodsa="Minor issue"),  # not minor to Debian's raters
            "CVE-2026-5": rel(nodsa="Minor issue"),  # P2
            "CVE-2026-6": rel(nodsa="Minor issue"),  # KEV in vulnflow's catalog
            "CVE-2026-7": rel(nodsa="Minor issue"),  # KEV says DT
            "CVE-2026-8": rel(nodsa="Minor issue"),  # shown again after its review date
            "CVE-2026-9": rel(nodsa="Minor issue"),  # taken back with unignore
            "CVE-2026-10": rel(nodsa="Minor", status="resolved", fixed="5.40.1-6+deb13u3"),  # update
        }
    }
    findings = [finding(f"CVE-2026-{i}") for i in (1, 2, 3, 4, 6, 9, 10)] + [
        finding("CVE-2026-5", severity="CRITICAL", cvssV3BaseScore=9.8, epssScore=0.5),
        finding("CVE-2026-7", isKev=True),
        finding("CVE-2026-8", state="EXPLOITABLE"),
    ]
    projects = [
        {"uuid": "p1", "name": "host:a", "version": "debian-13", "active": True,
         "tags": [{"name": "team-dev"}]},
    ]  # fmt: skip
    fake = FakePortfolio(projects, {"p1": findings})
    dt = DependencyTrack("http://dt", "k", transport=fake)
    tracker = DebianTracker(
        tmp_path, transport=FakeTransport({"GET /tracker/data/json": doc}), min_packages=0
    )
    ledger = tmp_path / "ignored.jsonl"
    # the decision taken back was on an older package version
    key = {"project_uuid": "p1", "component_uuid": "c-old", "vuln_uuid": "v-CVE-2026-9"}
    entries = [
        {"op": "ignore", **key, "project": "host:a", "component": "perl", "vuln_id": "CVE-2026-9"},
        {"op": "revert", **key},
    ]
    ledger.write_text("".join(json.dumps(e) + "\n" for e in entries), encoding="utf-8")
    today = date(2027, 1, 1)

    assert minor_policy(inv, {}) is None  # no KEV catalog: nothing can be ruled out
    assert auto_triage(inv, dt, tracker, ledger=ledger, today=today).written == []  # off
    policy = minor_policy(inv, {"CVE-2026-6": {}})
    want = [
        "dev/host:a@debian-13: perl CVE-2026-1 <- EXPLOITABLE (Debian calls it minor)",
        "dev/host:a@debian-13: perl CVE-2026-2 <- EXPLOITABLE (Debian calls it minor)",
    ]
    dry = auto_triage(inv, dt, tracker, ledger=ledger, today=today, policy=policy)
    assert dry.written == want and [c for c in fake.calls if c[0] == "PUT"] == []
    rep = auto_triage(inv, dt, tracker, apply=True, ledger=ledger, today=today, policy=policy)
    assert rep.errors == [] and rep.written == want
    a = fake.analyses[("p1", "c-new", "v-CVE-2026-1")]
    assert (a["analysisState"], a["analysisResponse"], a["isSuppressed"]) == (
        "EXPLOITABLE",
        "CAN_NOT_FIX",
        True,
    )
    assert a["analysisComments"][0]["comment"] == (
        "Debian tracker: not yet assigned (open) in trixie, source package perl; accepted "
        "automatically, Debian calls it minor; review by 2027-04-01; reviewed 2027-01-01 via vulnflow"
    )
    sec, newest = rule_closures_section(ledger.read_text().splitlines(), "")
    assert "**2** P3/P4 finding(s) accepted" in sec.text() and newest and not sec.notable


def test_recommend_picks_the_fix_for_the_installed_branch():
    from vulnflow.versions import recommend

    minimatch = ["10.2.1", "9.0.6", "8.0.5", "7.4.7", "6.2.1", "5.1.7", "4.2.4", "3.1.3"]
    assert recommend("9.0.3", minimatch) == "9.0.6"
    assert recommend("3.1.2", minimatch) == "3.1.3"
    assert recommend("go1.23.3", ["1.23.12", "1.24.6"]) == "1.23.12"
    assert recommend("go1.24.4", ["1.25.12", "1.26.5", "1.27.0-rc.2"]) == "1.25.12"  # branch gone
    assert recommend("8.3.2", ["11.1.1", "12.0.1", "13.0.1"]) == "11.1.1"  # no fix on 8.x
    assert recommend("v0.31.0", ["0.45.0", "0.52.0"]) == "0.45.0"
    assert recommend("1.0.0-rc1", ["1.0.0"]) == "1.0.0"  # pre-release is older than the release
    assert recommend("2.3.0", ["2.6.0", "2.8.0"]) == "2.6.0"
    assert recommend("2.7.0", ["2.6.0"]) == ""  # nothing newer
    assert recommend("UNKNOWN", ["1.0"]) == "" and recommend("1.0", ["abc"]) == ""


def test_patches_skips_osv_for_unknown_component_versions(inv):
    from vulnflow.clients import OSV
    from vulnflow.patches import is_go_pseudo_version, patched_findings

    for v in (
        "v0.0.0-20261105150651-e2e28adeee2c+dirty",
        "v1.5.1-0.20260910130453-bcfe9f230c1d",
        "v1.2.0-rc.1.0.20260101000000-abcdefabcdef",
        "v2.0.0-20200101000000-abcdefabcdef+incompatible",
    ):
        assert is_go_pseudo_version("pkg:golang/x@" + v, v), v
    for v in ("v1.2.0", "go1.24.6", "v1.2.3-rc.1", "v0.0.0-2026-abc"):
        assert not is_go_pseudo_version("pkg:golang/x@" + v, v), v
    assert not is_go_pseudo_version("pkg:npm/x", "v0.0.0-20261105150651-e2e28adeee2c")

    def finding(name, version, cve):
        return {
            "component": {"name": name, "version": version, "purl": f"pkg:golang/{name}@{version}"},
            "vulnerability": {"source": "NVD", "vulnId": cve, "severity": "MEDIUM"},
            "analysis": {},
        }

    findings = [
        finding("github.com/grafana/grafana", "UNKNOWN", "CVE-2018-1"),
        finding("github.com/grafana/grafana", "UNKNOWN", "CVE-2018-2"),
        finding("minimatch", "9.0.3", "CVE-2026-1"),
        # built from a commit: sorts before every release, so not sent to OSV either
        finding("github.com/prometheus/prometheus", "v0.0.0-20261105150651-e2e28adeee2c", "CVE-2026-2"),
    ]
    # a Debian package: left to `vulnflow debian`, neither looked up in DT nor sent to OSV
    findings.append(
        {
            "component": {
                "name": "curl",
                "version": "8.14.1-2+deb13u7",
                "purl": "pkg:deb/debian/curl@8.14.1-2%2Bdeb13u7?distro=debian-13",
            },
            "vulnerability": {"source": "OSV", "vulnId": "DEBIAN-CVE-2026-3", "severity": "HIGH"},
            "analysis": {},
        }
    )

    def dt_route(m, url, h, b):
        if "/project/tag/team-dev" in url:
            proj = [{"uuid": "p1", "name": "app", "active": True}]
            return Response(200, json.dumps(proj).encode(), {})
        if "/project/tag/" in url:
            return Response(200, b"[]", {})
        if "/finding/project/p1" in url:
            return Response(200, json.dumps(findings).encode(), {})
        return Response(200, json.dumps({"patchedVersions": ""}).encode(), {})

    osv_vulns = [
        {
            "id": "GHSA-m",
            "aliases": ["CVE-2026-1"],
            "affected": [
                {
                    "package": {"name": "minimatch"},
                    "ranges": [
                        {"events": [{"fixed": "10.2.1"}, {"fixed": "9.0.6"}, {"fixed": "3.1.3"}]}
                    ],
                }
            ],
        }
    ]
    dt = DependencyTrack("http://dt", "k", transport=FakeTransport({"GET /api/v1/": dt_route}))
    osv_t = FakeTransport({"POST /v1/query": {"vulns": osv_vulns}})
    rows, unknown, unversioned, pseudo, debian, errors = patched_findings(
        inv, dt, osv=OSV("https://osv.test", transport=osv_t)
    )
    assert errors == [] and unknown == 0 and unversioned == 2 and pseudo == 1 and debian == 1
    assert [(r.vuln_id, r.recommended, r.patched) for r in rows] == [
        ("CVE-2026-1", "9.0.6", "10.2.1, 9.0.6, 3.1.3")
    ]
    assert [json.loads(c[3])["package"]["purl"] for c in osv_t.calls] == ["pkg:golang/minimatch@9.0.3"]


def test_rpm_version_order_matches_rpmvercmp():
    from vulnflow.rpmver import compare, parse_nevr, vercmp

    older_first = [
        ("1.0", "1.1"),
        ("1.0", "1.0.1"),
        ("1.9", "1.10"),
        ("1.0a", "1.0b"),
        ("1.0~rc1", "1.0"),
        ("1.0~rc1", "1.0~rc2"),
        ("1.0", "1.0^git1"),
        ("1.0^git1", "1.0.1"),
        ("a", "1"),
        ("1.0", "1.0a"),
        ("0.074-2.el8", "0.074-10.el8"),
        ("2.el8", "2.el8_6.1"),
        ("2.el8_6.1", "2.el8_6.2"),
    ]
    for a, b in older_first:
        assert vercmp(a, b) == -1 and vercmp(b, a) == 1, (a, b)
    assert vercmp("1.01", "1.1") == 0 and vercmp("1_0", "1.0") == 0
    assert compare((0, "9.0", "1"), (1, "0.1", "1")) == -1  # epoch first
    assert parse_nevr("perl-HTTP-Tiny-0:0.074-2.el8") == ("perl-HTTP-Tiny", 0, "0.074", "2.el8")
    assert parse_nevr("not a nevr") is None


def test_vendor_purls():
    from vulnflow.vendors import parse_vendor_purl

    u = parse_vendor_purl(
        "pkg:deb/ubuntu/libperl5.34@5.34.0-3?upstream=perl%405.34.0-3ubuntu1.3&distro=ubuntu-22.04",
        "5.34.0-3",
    )
    assert u and (u.vendor, u.names, u.release, u.installed) == (
        "ubuntu",
        {"libperl5.34", "perl"},
        "jammy",
        "5.34.0-3ubuntu1.3",
    )
    j = parse_vendor_purl("pkg:deb/ubuntu/perl@5.34.0-3?distro=ubuntu-jammy", "")
    assert j and j.release == "jammy"
    r = parse_vendor_purl(
        "pkg:rpm/redhat/perl-HTTP-Tiny@0.074-2.el8?epoch=1&arch=noarch&distro=rhel-8.8", ""
    )
    assert r and (r.vendor, r.names, r.release, r.installed, r.epoch) == (
        "redhat",
        {"perl-http-tiny"},
        "8",
        "0.074-2.el8",
        1,
    )
    assert parse_vendor_purl("pkg:deb/debian/perl@5.36", "") is None
    assert parse_vendor_purl("pkg:rpm/fedora/bash@5", "") is None
    assert parse_vendor_purl("pkg:pypi/requests@2", "") is None
    nod = parse_vendor_purl("pkg:rpm/redhat/bash@5.1-1.el9", "")
    assert nod and nod.release == ""  # no distro qualifier: release unknown


def test_vendor_lookup_ubuntu_and_redhat(inv, tmp_path):
    from datetime import date

    from vulnflow.triage import load_review
    from vulnflow.vendors import VendorApi, VendorInfo, _reason, vendor_findings

    def st(codename, status, description="", pocket="security"):
        return {
            "release_codename": codename,
            "status": status,
            "description": description,
            "pocket": pocket,
            "component": None,
        }

    ubuntu_rec = {
        "id": "CVE-2024-10001",
        "priority": "medium",
        "packages": [
            {
                "name": "perl",
                "statuses": [
                    st("jammy", "released", "5.34.0-3ubuntu1.2"),
                    st("noble", "ignored", "see notes"),
                    st("focal", "DNE"),
                    st("bionic", "needed"),
                    st("upstream", "needed"),
                ],
            },
            {"name": "other", "statuses": [st("jammy", "released", "9.9")]},
        ],
    }
    cpe8, cpe9, cpe7 = (
        "cpe:/o:redhat:enterprise_linux:8",
        "cpe:/o:redhat:enterprise_linux:9",
        "cpe:/o:redhat:rhel_els:7",
    )
    redhat_rec = {
        "threat_severity": "Moderate",
        "affected_release": [
            {"cpe": cpe8, "advisory": "RHSA-2023:7174", "package": "perl-HTTP-Tiny-0:0.074-2.el8"},
            {
                "cpe": "cpe:/o:redhat:rhel_eus:8.6",
                "advisory": "RHSA-2024:0422",
                "package": "perl-HTTP-Tiny-0:0.074-1.el8_6.1",
            },
        ],
        "package_state": [
            {"cpe": cpe7, "fix_state": "Out of support scope", "package_name": "perl-HTTP-Tiny"},
            {"cpe": cpe9, "fix_state": "Will not fix", "package_name": "perl-HTTP-Tiny"},
            {"cpe": cpe8, "fix_state": "Affected", "package_name": "perl:5.30/perl-HTTP-Tiny"},
        ],
    }
    module_rec = {
        "threat_severity": "Low",
        "package_state": [
            {"cpe": cpe8, "fix_state": "Affected", "package_name": "perl:5.30/perl-HTTP-Tiny"}
        ],
    }

    def finding(name, purl, cve):
        version = purl.split("@", 1)[1].split("?", 1)[0] if "@" in purl else ""  # as in real DT data
        return {
            "component": {
                "name": name,
                "version": version,
                "purl": purl,
                "uuid": f"c-{name}-{purl[-8:]}",
            },
            "vulnerability": {"source": "NVD", "vulnId": cve, "severity": "HIGH", "uuid": f"v-{cve}"},
            "analysis": {},
        }

    ub = "pkg:deb/ubuntu/perl@%s?distro=ubuntu-%s"
    rh = "pkg:rpm/redhat/perl-HTTP-Tiny@%s?epoch=0&distro=rhel-%s"
    findings = [
        finding("perl", ub % ("5.34.0-3ubuntu1.1", "22.04"), "CVE-2024-10001"),  # jammy: older -> update
        finding(
            "libperl",
            "pkg:deb/ubuntu/libperl@5.34?upstream=perl%405.34.0-3ubuntu1.3&distro=ubuntu-22.04",
            "CVE-2024-10001",
        ),  # fixed
        finding("perl", ub % ("5.38.2-3", "24.04"), "CVE-2024-10001"),  # noble: ignored -> wontfix
        finding("perl", ub % ("5.30.0-9", "20.04"), "CVE-2024-10001"),  # focal: DNE -> not-affected
        finding("perl", ub % ("5.26.1-6", "18.04"), "CVE-2024-10001"),  # bionic: needed -> no-fix
        finding("perl", ub % ("5.40.0-1", "26.04"), "CVE-2024-10001"),  # release not mapped -> unmatched
        finding("perl-HTTP-Tiny", rh % ("0.074-1.el8", "8.8"), "CVE-2024-10002"),  # update
        finding("perl-HTTP-Tiny", rh % ("0.074-2.el8_6.1", "8.6"), "CVE-2024-10002"),  # fixed
        finding("perl-HTTP-Tiny", rh % ("0.076-1.el9", "9.4"), "CVE-2024-10002"),  # will not fix
        finding("perl-HTTP-Tiny", rh % ("0.070-1.el7", "7.9"), "CVE-2024-10002"),  # out of support scope
        finding(
            "perl-HTTP-Tiny", rh % ("0.074-1.el8", "8.8"), "CVE-2024-10003"
        ),  # module stream only: no-fix
        finding(
            "bash", "pkg:rpm/redhat/bash@5.1-1.el9?distro=rhel-9.4", "CVE-2024-10004"
        ),  # no record: unmatched
        finding(
            "perl", "pkg:deb/debian/perl@5.36?distro=debian-12", "CVE-2024-10001"
        ),  # not a vendor purl
        finding(
            "requests", "pkg:pypi/requests@2", "GHSA-xxxx-yyyy-zzzz"
        ),  # not a CVE, not a vendor purl
    ]

    def dt_route(m, url, h, b):
        if "/project/tag/team-dev" in url:
            return Response(
                200, json.dumps([{"uuid": "p1", "name": "app", "active": True}]).encode(), {}
            )
        if "/project/tag/" in url:
            return Response(200, b"[]", {})
        return Response(200, json.dumps(findings).encode(), {})

    dt = DependencyTrack("http://dt", "k", transport=FakeTransport({"GET /api/v1/": dt_route}))
    t = FakeTransport(
        {
            "GET /security/cves/CVE-2024-10001.json": ubuntu_rec,
            "GET /securitydata/cve/CVE-2024-10002.json": redhat_rec,
            "GET /securitydata/cve/CVE-2024-10003.json": module_rec,
        }  # CVE-2024-10004: the fake answers 404
    )
    told: list[tuple[str, int]] = []
    res = vendor_findings(
        inv, dt, tmp_path, ubuntu=True, redhat=True, transport=t, notify=lambda v, n: told.append((v, n))
    )
    assert res.errors == []
    by = {(r.vendor, r.version, r.vuln_id): r for r in res.rows}
    got = {k: (r.action, r.release, r.fixed) for k, r in by.items()}
    assert got == {
        ("ubuntu", "5.34.0-3ubuntu1.1", "CVE-2024-10001"): ("update", "jammy", "5.34.0-3ubuntu1.2"),
        ("ubuntu", "5.34.0-3ubuntu1.3", "CVE-2024-10001"): ("fixed", "jammy", "5.34.0-3ubuntu1.2"),
        ("ubuntu", "5.38.2-3", "CVE-2024-10001"): ("wontfix", "noble", ""),
        ("ubuntu", "5.30.0-9", "CVE-2024-10001"): ("not-affected", "focal", ""),
        ("ubuntu", "5.26.1-6", "CVE-2024-10001"): ("no-fix", "bionic", ""),
        ("redhat", "0.074-1.el8", "CVE-2024-10002"): ("update", "rhel8", "0.074-2.el8"),
        ("redhat", "0.074-2.el8_6.1", "CVE-2024-10002"): ("fixed", "rhel8", "0.074-2.el8"),
        ("redhat", "0.076-1.el9", "CVE-2024-10002"): ("wontfix", "rhel9", ""),
        ("redhat", "0.070-1.el7", "CVE-2024-10002"): ("wontfix", "rhel7", ""),
        ("redhat", "0.074-1.el8", "CVE-2024-10003"): ("no-fix", "rhel8", ""),  # module stream only
    }
    assert by[("redhat", "0.074-1.el8", "CVE-2024-10002")].note == "RHSA-2023:7174"
    assert res.unmatched == 2  # Ubuntu 26.04 (release not mapped) and bash (no record)
    assert res.considered == {"ubuntu": 6, "redhat": 6}
    assert res.contacted == {"ubuntu": 1, "redhat": 3}
    assert sorted(told) == [("redhat", 3), ("ubuntu", 1)]
    urls = sorted(c[1] for c in t.calls)
    assert urls == [
        "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2024-10002.json",
        "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2024-10003.json",
        "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2024-10004.json",
        "https://ubuntu.com/security/cves/CVE-2024-10001.json",
    ]

    # a second run answers from the cache (404s too): nothing is requested or announced
    t2 = FakeTransport({})
    again = vendor_findings(
        inv,
        dt,
        tmp_path,
        ubuntu=True,
        redhat=True,
        transport=t2,
        notify=lambda v, n: told.append((v, n)),
    )
    assert (
        t2.calls == []
        and again.contacted == {"ubuntu": 0, "redhat": 0}
        and len(again.rows) == len(res.rows)
    )

    # a vendor that was not asked for is not contacted at all
    t3 = FakeTransport({"GET /securitydata/cve/": redhat_rec})
    only = vendor_findings(inv, dt, tmp_path / "fresh", redhat=True, transport=t3)
    assert only.considered == {"redhat": 6} and all("ubuntu.com" not in c[1] for c in t3.calls)

    # the reason text is what `ignore` writes, and a row goes through load_review unchanged
    fixed_row = by[("ubuntu", "5.34.0-3ubuntu1.3", "CVE-2024-10001")]
    assert (
        fixed_row.reason
        == "Ubuntu: fixed in 5.34.0-3ubuntu1.2 (jammy), installed 5.34.0-3ubuntu1.3 is not older"
    )
    review = tmp_path / "review.json"
    review.write_text(json.dumps([asdict(fixed_row)]), encoding="utf-8")
    assert (
        load_review(review, today=date(2026, 11, 23))[0].comment
        == fixed_row.reason + "; reviewed 2026-11-23 via vulnflow"
    )
    wontfix = by[("ubuntu", "5.38.2-3", "CVE-2024-10001")]
    assert wontfix.reason == "Ubuntu: ignored in noble: see notes"
    esm = VendorInfo(
        "ubuntu", "perl", "jammy", "released", "", "5.34.0-3ubuntu1.9", "", "esm-infra", "fixed"
    )
    assert (
        _reason("ubuntu", esm, "5.34.0-3ubuntu1.9")
        == "Ubuntu: fixed in 5.34.0-3ubuntu1.9 (jammy, esm-infra), installed 5.34.0-3ubuntu1.9 "
        "is not older"
    )

    # ids go into a URL, so anything that is not a CVE id is refused
    with pytest.raises(ValueError):
        VendorApi("ubuntu", "https://ubuntu.com", "security/cves/{cve}.json", tmp_path).record(
            "../../etc/passwd"
        )


class FakeAnalysisApi:
    """DT's /api/v1/analysis as a stateful fake: PUT replaces the analysis (and adds the comment),
    GET returns it, 404 if none. `analyses` is keyed by component uuid."""

    def __init__(self, analyses: dict[str, dict] | None = None, comments: bool = True):
        self.analyses = analyses or {}
        self.comments = comments
        self.puts: list[dict] = []

    def get(self, m, url, h, b):
        comp = url.split("component=")[1].split("&")[0]
        if comp not in self.analyses:
            return Response(404, b'{"detail":"none"}', {})
        return Response(200, json.dumps(self.analyses[comp]).encode(), {})

    def put(self, m, url, h, b):
        body = json.loads(b)
        self.puts.append(body)
        a = {"analysisState": body["analysisState"], "isSuppressed": body["isSuppressed"]}
        if self.comments:
            a["analysisComments"] = [{"comment": body["comment"]}]
        self.analyses[body["component"]] = a
        return Response(200, b"{}", {})

    def http(self):
        from vulnflow.net import Http

        routes: dict[str, object] = {"GET /api/v1/analysis": self.get, "PUT /api/v1/analysis": self.put}
        return Http("http://dt", transport=FakeTransport(routes))


def _review(tmp_path, comps):
    """A review file with one row per component uuid; returns the loaded items."""
    from vulnflow.triage import load_review

    rows = [
        {
            "team": "dev",
            "project": "app",
            "project_uuid": "P1",
            "component": f"pkg-{c}",
            "component_uuid": c,
            "vuln_id": "CVE-2024-10001",
            "vuln_uuid": "V1",
            "reason": "Debian tracker: fixed in 1.0",
        }
        for c in comps
    ]
    f = tmp_path / "review.json"
    f.write_text(json.dumps(rows), encoding="utf-8")
    return load_review(f)


def test_ignore_leaves_triaged_findings_alone_and_logs_what_it_replaced(tmp_path):
    from vulnflow.triage import apply_ignores, outstanding

    api = FakeAnalysisApi(
        {
            "C1": {"analysisState": "EXPLOITABLE", "isSuppressed": False},  # a human decided
            "C3": {"analysisState": "IN_TRIAGE", "isSuppressed": False},
        }
    )
    ledger = tmp_path / "data" / "ignored.jsonl"
    items = _review(tmp_path, ["C1", "C2", "C3"])

    written, _, kept, errors = apply_ignores(api.http(), items, "NOT_AFFECTED", ledger=ledger)
    assert errors == []
    assert [i.component_uuid for i in written] == ["C2"]  # nothing there before
    assert [(k.item.component_uuid, k.state) for k in kept] == [
        ("C1", "EXPLOITABLE"),
        ("C3", "IN_TRIAGE"),
    ]
    assert [p["component"] for p in api.puts] == ["C2"]  # the triaged ones were never written
    assert api.analyses["C1"]["analysisState"] == "EXPLOITABLE"

    # --overwrite replaces them, and the ledger remembers what was there
    written, _, kept, _ = apply_ignores(api.http(), items, "NOT_AFFECTED", overwrite=True, ledger=ledger)
    assert [i.component_uuid for i in written] == ["C1", "C3"] and kept == []  # C2 is already done
    prev = {r.component_uuid: (r.previous_state, r.previous_suppressed) for r in outstanding(ledger)}
    assert prev == {"C2": ("NOT_SET", False), "C1": ("EXPLOITABLE", False), "C3": ("IN_TRIAGE", False)}


def test_unignore_restores_the_previous_analysis_only_if_unchanged(tmp_path):
    from vulnflow.triage import apply_ignores, apply_reverts, outstanding, plan_reverts

    api = FakeAnalysisApi({"C1": {"analysisState": "IN_TRIAGE", "isSuppressed": True}})
    ledger = tmp_path / "ignored.jsonl"
    items = _review(tmp_path, ["C1", "C2", "C3"])
    apply_ignores(api.http(), items, "NOT_AFFECTED", overwrite=True, ledger=ledger)
    assert all(a["analysisState"] == "NOT_AFFECTED" and a["isSuppressed"] for a in api.analyses.values())

    # between ignore and undo, somebody changes C3 on their own
    api.analyses["C3"] = {"analysisState": "FALSE_POSITIVE", "isSuppressed": True}
    api.puts.clear()

    todo = plan_reverts(ledger)
    assert [(t.component_uuid, t.previous_state, t.previous_suppressed) for t in todo] == [
        ("C1", "IN_TRIAGE", True),
        ("C2", "NOT_SET", False),
        ("C3", "NOT_SET", False),
    ]
    reverted, skipped, errors = apply_reverts(api.http(), todo, ledger)
    assert errors == []
    assert [r.component_uuid for r in reverted] == ["C1", "C2"]
    assert [(i.component_uuid, why) for i, why in skipped] == [
        ("C3", "now FALSE_POSITIVE, suppressed: not as vulnflow left it (NOT_AFFECTED)")
    ]
    by_comp = {p["component"]: p for p in api.puts}
    assert by_comp["C1"] == {
        "project": "P1",
        "component": "C1",
        "vulnerability": "V1",
        "analysisState": "IN_TRIAGE",
        "comment": "Reverted via vulnflow: back to IN_TRIAGE (suppressed)",
        "isSuppressed": True,
    }
    assert (by_comp["C2"]["analysisState"], by_comp["C2"]["isSuppressed"]) == ("NOT_SET", False)
    assert "C3" not in by_comp and api.analyses["C3"]["analysisState"] == "FALSE_POSITIVE"
    assert [o.component_uuid for o in outstanding(ledger)] == ["C3"]  # only the untouched one is left

    # ignoring again after a revert counts once, with the latest previous state
    apply_ignores(api.http(), items[:1], "NOT_AFFECTED", overwrite=True, ledger=ledger)
    again = {o.component_uuid: o.previous_state for o in outstanding(ledger)}
    assert again == {"C3": "NOT_SET", "C1": "IN_TRIAGE"}

    # --forget-changed: C3's False Positive stands and it leaves the ledger; C1 is reverted
    api.puts.clear()
    todo = plan_reverts(ledger)
    reverted, skipped, errors = apply_reverts(api.http(), todo, ledger, forget_changed=True)
    assert errors == [] and [r.component_uuid for r in reverted] == ["C1"]
    assert [(i.component_uuid, why.endswith("; dropped from the ledger")) for i, why in skipped] == [
        ("C3", True)
    ]
    assert "C3" not in {p["component"] for p in api.puts}  # nothing written for it
    assert outstanding(ledger) == [] and plan_reverts(ledger) == []
    ops = [json.loads(line) for line in ledger.read_text().splitlines()]
    assert [(e["component_uuid"], e["found_state"]) for e in ops if e["op"] == "forget"] == [
        ("C3", "FALSE_POSITIVE")
    ]


def test_ignore_and_unignore_take_a_selection(tmp_path, monkeypatch, capsys):
    """#189: `ignore --component X --vuln ID --reason ...` picks open findings like a
    [triage.*] rule (aliases, versions, project globs) instead of a review file."""
    from vulnflow.__main__ import main

    def finding(comp, version, vid, aliases=()):
        vuln = {"uuid": f"V-{vid}", "vulnId": vid, "aliases": [{"cveId": a} for a in aliases]}
        return {"component": {"uuid": f"{comp}-{version}", "name": comp, "version": version},
                "vulnerability": vuln, "analysis": {}}  # fmt: skip

    def project(uuid, name):
        return {"uuid": uuid, "name": name, "version": "13", "active": True,
                "tags": [{"name": "team-sysadm"}]}  # fmt: skip

    fake = FakePortfolio(
        [project("a", "host:web1"), project("b", "host:web2"), project("c", "host:db")],
        {
            "a": [finding("openssl", "3.5.9", "CVE-2026-1"), finding("openssl", "3.5.9", "CVE-2026-9")],
            "b": [finding("OpenSSL", "3.5.9", "GHSA-x", aliases=["CVE-2026-1"])],  # via its alias
            "c": [finding("openssl", "3.5.9", "CVE-2026-1")],  # project pattern: no
        },
    )
    monkeypatch.setattr(
        "vulnflow.__main__._dtrack",
        lambda required=False: DependencyTrack("http://dt", "k", transport=fake),
    )
    env_file = tmp_path / ".env"
    env_file.write_text("")
    args = ["--env-file", str(env_file), "--inventory", str(INV), "--data-dir", str(tmp_path)]

    # without the reason (or with --from as well): refused
    assert main([*args, "ignore", "--component", "openssl", "--vuln", "CVE-2026-1"]) == 2
    assert "needs --component, --vuln and --reason" in capsys.readouterr().err
    assert main([*args, "ignore", "--from", "x.json", "--component", "openssl"]) == 2

    sel = ["ignore", "--component", "openssl", "--vuln", "CVE-2026-1", "--project", "host:web*",
           "--reason", "not  reachable here", "--state", "EXPLOITABLE", "--response", "CAN_NOT_FIX",
           "--review-by", "2099-01-01"]  # fmt: skip
    assert main([*args, *sel]) == 0
    out = capsys.readouterr().out
    assert "sysadm/host:web1@13: openssl 3.5.9 CVE-2026-1 -> EXPLOITABLE" in out
    assert "sysadm/host:web2@13: OpenSSL 3.5.9 GHSA-x -> EXPLOITABLE" in out
    assert "host:db" not in out and "CVE-2026-9" not in out
    assert "comment: not reachable here; review by 2099-01-01; reviewed " in out
    assert "dry run: 2 finding(s)" in out
    assert [c for c in fake.calls if c[0] == "PUT"] == []

    assert main([*args, "ignore", "--component", "zlib", "--vuln", "CVE-1", "--reason", "x"]) == 0
    assert "nothing matched" in capsys.readouterr().err

    # --apply writes, then recalculates the touched projects' metrics and the portfolio, so
    # DT's dashboard doesn't wait for its daily run; unignore does the same
    from vulnflow.net import Http

    monkeypatch.setenv("DT_ADMIN_PASSWORD", secrets.token_hex(8))
    monkeypatch.setattr("vulnflow.bootstrap.dt_admin_http", lambda url, pw: Http(url, transport=fake))

    def metric_calls() -> list[str]:
        return [path for _, path in fake.calls if path.startswith("api/v1/metrics/")]

    assert main([*args, *sel, "--apply"]) == 0
    assert "2 written" in capsys.readouterr().out
    assert metric_calls() == [
        "api/v1/metrics/project/a/refresh",
        "api/v1/metrics/project/b/refresh",
        "api/v1/metrics/portfolio/refresh",
    ]
    assert main([*args, *sel, "--apply"]) == 0  # nothing new written: no recalculation
    assert len(metric_calls()) == 3
    assert main([*args, "unignore", "--project", "host:web1", "--apply"]) == 0
    assert "1 reverted" in capsys.readouterr().out
    assert metric_calls()[3:] == ["api/v1/metrics/project/a/refresh", "api/v1/metrics/portfolio/refresh"]

    # unignore: only the ledger entries the selection names
    ledger = tmp_path / "ignored.jsonl"
    entries = [
        {"op": "ignore", "team": "sysadm", "project": proj, "project_uuid": pu, "component": comp,
         "version": "3.5.9", "component_uuid": f"{comp}-3.5.9", "vuln_id": vid, "vuln_uuid": f"V-{vid}",
         "comment": "x", "state": "NOT_AFFECTED", "previous_state": "NOT_SET"}
        for proj, pu, comp, vid in [("host:web1", "a", "openssl", "CVE-2026-1"),
                                    ("host:db", "c", "openssl", "CVE-2026-1"),
                                    ("host:web1", "a", "curl", "CVE-2026-5")]
    ]  # fmt: skip
    ledger.write_text("".join(json.dumps(e) + "\n" for e in entries))
    assert main([*args, "unignore", "--component", "OpenSSL", "--project", "host:web*"]) == 0
    out = capsys.readouterr().out
    assert "sysadm/host:web1: openssl CVE-2026-1: NOT_AFFECTED -> NOT_SET [ledger]" in out
    assert "host:db" not in out and "curl" not in out
    assert "dry run: 1 finding(s) would be reverted" in out


def test_unignore_from_a_review_file_checks_the_vulnflow_comment(tmp_path):
    from vulnflow.triage import apply_ignores, apply_reverts, plan_reverts

    ledger = tmp_path / "none.jsonl"  # no ledger: these were ignored before it existed
    items = _review(tmp_path, ["C1", "C2"])
    api = FakeAnalysisApi()
    apply_ignores(
        api.http(), items[:1], "NOT_AFFECTED"
    )  # C1 written by vulnflow (comment has the marker)
    api.analyses["C2"] = {  # C2 set to the same state by a person
        "analysisState": "NOT_AFFECTED",
        "isSuppressed": True,
        "analysisComments": [{"comment": "not exposed, checked by hand"}],
    }
    api.puts.clear()
    todo = plan_reverts(ledger, items)
    assert [t.from_ledger for t in todo] == [False, False]
    reverted, skipped, _ = apply_reverts(api.http(), todo)
    assert [r.component_uuid for r in reverted] == ["C1"]
    assert [(i.component_uuid, why) for i, why in skipped] == [
        ("C2", "no comment ending 'via vulnflow': not written by vulnflow")
    ]

    # if DT returns no comment list at all the marker cannot be checked, so the state decides
    quiet = FakeAnalysisApi(
        {"C1": {"analysisState": "NOT_AFFECTED", "isSuppressed": True}}, comments=False
    )
    reverted, _, _ = apply_reverts(quiet.http(), plan_reverts(ledger, items[:1]))
    assert [r.component_uuid for r in reverted] == ["C1"]


def test_ledger_rejects_a_corrupt_line(tmp_path):
    from vulnflow.triage import ReviewFileError, outstanding

    ledger = tmp_path / "ignored.jsonl"
    ledger.write_text('{"op": "ignore", "project_uuid": "P1"}\n', encoding="utf-8")
    with pytest.raises(ReviewFileError, match="line 1"):
        outstanding(ledger)
    assert outstanding(tmp_path / "missing.jsonl") == []


def test_suggest_subscriptions_from_dt_components():
    from vulnflow.clients import DependencyTrack
    from vulnflow.subscriptions import suggest

    inv_text = TEAMS_TOML + '[teams.sysadm.opencve.products]\nlinux = ["linux_kernel"]\n'
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "inv.toml").write_text(inv_text, encoding="utf-8")
        inv = load_inventory(Path(d) / "inv.toml")

    def comp(name, cpe, purl, classifier="LIBRARY"):
        return {"name": name, "cpe": cpe, "purl": purl, "classifier": classifier}

    cpe = "cpe:2.3:{}:*:*:*:*:*:*:*"
    projects = {
        "team-sysadm": [
            {"uuid": "h1", "name": "host:web1", "active": True},
            {"uuid": "h2", "name": "host:db1", "active": True},
            {"uuid": "old", "name": "host:gone", "active": False},
        ],
    }
    components = {
        "h1": [
            comp(
                "libssl3t64",
                cpe.format("a:libssl3t64:libssl3t64:3.5.4"),
                "pkg:deb/debian/libssl3t64@3.5.4",
            ),
            comp("nginx", cpe.format("a:nginx:nginx:1.27.4"), "pkg:deb/debian/nginx@1.27.4"),
            comp(
                "openssh-server",
                cpe.format("a:openssh:openssh:10.0"),
                "pkg:deb/debian/openssh-server@10.0",
            ),
            comp("linux_kernel", cpe.format("o:linux:linux_kernel:7.3.5"), "pkg:generic/linux@7.3.5"),
            comp("requests", cpe.format("a:psf:requests:2.32.3"), "pkg:pypi/requests@2.32.3"),
            comp("acl", "", "pkg:deb/debian/acl@2.3"),  # no CPE, not a known package
        ],
        "h2": [
            comp(
                "libssl3t64",
                cpe.format("a:libssl3t64:libssl3t64:3.5.4"),
                "pkg:deb/debian/libssl3t64@3.5.4",
            ),
            comp("libcrypto", cpe.format("a:openssl:libcrypto:3.5.4"), "", "APPLICATION"),
        ],
        "old": [comp("thing", cpe.format("a:ancient:thing:1"), "pkg:deb/debian/thing@1")],
    }

    def route(m, url, h, b):
        if "/project/tag/" in url:
            tag = url.split("/project/tag/")[1].split("?")[0]
            return Response(200, json.dumps(projects.get(tag, [])).encode(), {})
        uuid = url.split("/component/project/")[1].split("?")[0]
        return Response(200, json.dumps(components[uuid]).encode(), {})

    t = FakeTransport({"GET /api/v1/": route})
    dt = DependencyTrack("http://dt", "k", transport=t)
    out = suggest(inv, dt)
    assert any("/api/v1/component/project/h1?pageSize=100&pageNumber=1" in c[1] for c in t.calls)
    assert "not checked against OpenCVE (no OPENCVE_TOKEN): expect wrong names" in out
    # unchecked: syft's guesses and the known NVD names side by side; libssl3t64 is in both
    # projects, so its known name openssl:openssl comes first
    assert '# openssl = ["openssl", "libcrypto"]' in out
    for pair in ('# f5 = ["nginx"]', '# nginx = ["nginx"]', '# openbsd = ["openssh"]'):
        assert pair in out
    assert "requests" not in out and "linux_kernel" not in out and "ancient" not in out
    assert "# users: 0 projects tagged team-users, 0 candidates" in out
    assert "requests" in suggest(inv, dt, libraries=True)

    # with OpenCVE: ranked by projects, then CVEs; unknown names and ones without CVEs go
    from vulnflow.clients import OpenCVE

    counts = {
        ("openssl", "openssl"): 300,
        ("openssl", "libcrypto"): 0,
        ("f5", "nginx"): 40,
        ("nginx", "nginx"): 3,
        ("openbsd", "openssh"): 120,
    }

    def oc_route(m, url, h, b):
        vendor, product = url.split("/vendors/")[1].split("/cves")[0].split("/products/")
        n = counts.get((vendor, product))
        if n is None:
            return Response(404, b"{}", {})
        assert "page_size=1" in url
        return Response(200, json.dumps({"count": n, "results": []}).encode(), {})

    oc = OpenCVE("http://oc", "org", "tok", transport=FakeTransport({"GET /api/v2/vendors/": oc_route}))
    out = suggest(inv, dt, opencve=oc)
    lines = [ln for ln in out.splitlines() if ln.startswith("# ") and " = [" in ln]
    assert [ln.split(" = ")[0] for ln in lines] == ["# openssl", "# openbsd", "# f5", "# nginx"]
    assert lines[0].startswith(
        '# openssl = ["openssl"]   # openssl: 300 CVEs, 2 projects (host:db1, host:web1; deb)'
    )
    assert "left out: 2 names OpenCVE doesn't know, 1 with fewer than 1 CVEs (--list-skipped" in out
    listed = suggest(inv, dt, opencve=oc, list_skipped=True)
    assert "unknown: libssl3t64:libssl3t64, openssh:openssh" in listed
    assert "few CVEs: openssl:libcrypto (0)" in listed
    # --min-cves raises the bar
    assert "# nginx = " not in suggest(inv, dt, opencve=oc, min_cves=10)


def load_agent():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "vulnflow_agent", ROOT / "scripts" / "vulnflow-agent.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def syft_doc(*pkgs: tuple[str, str], spec: str = "1.6") -> str:
    comps = [
        {
            "type": "library",
            "bom-ref": f"r-{n}",
            "name": n,
            "version": v,
            "purl": f"pkg:deb/debian/{n}@{v}",
        }
        for n, v in pkgs
    ]
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": spec, "components": comps})


def test_machines_groups_overrides_and_defaults(tmp_path):
    _, m = load_estate(tmp_path)
    assert m.groups == {"servers": ["web1", "db1"], "laptops": ["mbp"]}
    web1, db1, mbp, lone = (m.hosts[h] for h in ("web1", "db1", "mbp", "lone"))
    assert (web1.group, web1.team, web1.kind, web1.scans) == (
        "servers",
        "sysadm",
        "linux",
        ["system", "containers"],
    )
    assert (db1.scans, db1.version, db1.group) == (["system"], "pinned-1", "servers")
    assert (mbp.kind, mbp.scans) == ("macos", ["brew", "languages", "apps"])
    assert (lone.group, lone.scans) == ("", ["system"])
    assert m.code["myapp"].host == "web1" and m.cpe_map == {"ripgrep": "burntsushi:ripgrep"}
    assert load_machines(tmp_path / "absent.toml", {}).hosts == {}


@pytest.mark.parametrize(
    "bad",
    [
        MACHINES_TOML.replace('hosts = ["mbp"]', 'hosts = ["mbp", "web1"]'),  # in two groups
        MACHINES_TOML.replace('team = "users"', 'team = "nope"'),
        MACHINES_TOML.replace('scans = ["system"]', 'scans = ["rm"]'),
        MACHINES_TOML.replace('version = "pinned-1"', 'ssh = "db1"'),  # pull-mode key is gone
        MACHINES_TOML.replace('host = "web1"', 'host = "ghost"'),
        MACHINES_TOML.replace('path = "/srv/myapp"', 'path = "srv/../x"'),
        MACHINES_TOML.replace("burntsushi:ripgrep", "no-colon"),
        MACHINES_TOML + '[hosts.x]\nteam = "dev"\nlanguage_paths = ["/etc"]\n',
        MACHINES_TOML + '[hosts.y]\ngroup = "nogroup"\nteam = "dev"\n',
        MACHINES_TOML + "[machines.old]\n",
        MACHINES_TOML.replace('version = "pinned-1"', 'containers_as = "root"'),  # no containers
        MACHINES_TOML.replace('kind = "macos"', 'kind = "macos"\ncontainers_as = "root"'),
        MACHINES_TOML.replace('hosts = ["web1", "db1"]', 'hosts = ["web1", "db1"]\ncontainers_as = "x"'),
        MACHINES_TOML.replace('version = "pinned-1"', 'govulncheck = "bin/govulncheck"'),  # relative
        MACHINES_TOML.replace('version = "pinned-1"', 'govulncheck = "/opt/../bin/govulncheck"'),
        # no scan that finds Go binaries
        MACHINES_TOML.replace('kind = "macos"', 'kind = "macos"\nscans = ["brew"]\ngovulncheck = "/x"'),
    ],
)
def test_machines_validation(tmp_path, bad):
    with pytest.raises(SystemExit):
        load_estate(tmp_path, bad)


def test_agent_config_projects_and_tags(tmp_path):
    from vulnflow.machines import agent_config

    inv, m = load_estate(tmp_path)
    url = "https://vf.tail1.ts.net:8180"
    web1 = agent_config(m.hosts["web1"], m, inv, url)
    assert web1["vulnflow_agent_config"] == load_agent().CONFIG_FORMAT
    assert web1["host_project"] == {
        "name": "host:web1",
        "version": "",
        "tags": ["team-sysadm", "kind-host", "group-servers"],
        "scans": ["system"],
    }
    assert web1["containers"] == {"tags": ["team-dev", "kind-container", "host-web1"]}
    assert web1["code"] == [
        {
            "name": "code:myapp",
            "path": "/srv/myapp",
            "version": "",
            "tags": ["team-dev", "kind-app", "host-web1"],
        }
    ]
    assert web1["dt_url"] == url and web1["cpe_map"] == {"ripgrep": "burntsushi:ripgrep"}
    mbp = agent_config(m.hosts["mbp"], m, inv, url)
    assert mbp["host_project"]["tags"] == ["team-users", "kind-laptop", "group-laptops"]
    assert mbp["containers"] is None and mbp["code"] == []
    assert agent_config(m.hosts["lone"], m, inv, url)["host_project"]["tags"] == [
        "team-dev",
        "kind-host",
    ]


def test_agent_bundle_root_instance_only_for_containers(tmp_path):
    from vulnflow.machines import agent_config, agent_root_config, write_bundle

    url = "https://vf.tail1.ts.net:8180"
    inv, m = load_estate(tmp_path)
    web1 = m.hosts["web1"]
    assert agent_config(web1, m, inv, url)["role"] == "user"
    assert agent_root_config(web1, m, inv, url) is None  # default: containers as the user
    text = MACHINES_TOML.replace(
        'hosts = ["web1", "db1"]', 'hosts = ["web1", "db1"]\ncontainers_as = "root"'
    ).replace('version = "pinned-1"', 'version = "pinned-1"\ncontainers_as = "user"')
    inv, m = load_estate(tmp_path, text)
    user = agent_config(m.hosts["web1"], m, inv, url)
    root = agent_root_config(m.hosts["web1"], m, inv, url)
    assert user["containers"] is None and user["host_project"]["scans"] == ["system"]
    assert user["code"]  # code stays with the user instance
    assert root is not None and root["role"] == "root"
    assert root["containers"] == {"tags": ["team-dev", "kind-container", "host-web1"]}
    assert root["host_project"] is None and root["code"] == [] and root["language_paths"] == []
    out = tmp_path / "agents"
    key = secrets.token_hex(8)
    d = write_bundle(out, "web1", user, key, root)
    assert json.loads((d / "config-root.json").read_text())["role"] == "root"
    assert (d / "config-root.json").stat().st_mode & 0o777 == 0o600
    write_bundle(out, "web1", user, key)  # back to containers_as = "user"
    assert not (d / "config-root.json").exists()


def test_agent_runs_only_its_role(tmp_path):
    a = load_agent()
    p = tmp_path / "config.json"
    user: dict[str, Any] = {"role": "user", "host_project": {"scans": ["system"]}, "containers": None}
    root: dict[str, Any] = {"role": "root", "host_project": None, "code": [], "containers": {"tags": []}}
    a.check_role(user, p, 1000)
    a.check_role({k: v for k, v in user.items() if k != "role"}, p, 1000)  # older bundles
    a.check_role(root, p, 0)
    with pytest.raises(SystemExit, match="not as root"):
        a.check_role(user, p, 0)
    with pytest.raises(SystemExit, match="root instance"):
        a.check_role(root, p, 1000)
    with pytest.raises(SystemExit, match="only containers"):
        a.check_role({**root, "host_project": {"scans": ["system"]}}, p, 0)
    with pytest.raises(SystemExit, match="only containers"):
        a.check_role({**root, "code": [{"name": "code:x", "path": "/srv/x"}]}, p, 0)


def test_machines_github_section(inv, tmp_path):
    mf = tmp_path / "m.toml"
    mf.write_text('[github.miniapp]\nrepo = "someone/mini-app"\nteam = "users"\n')
    g = load_machines(mf, inv.teams).github["miniapp"]
    assert (g.repo, g.asset, g.team) == ("someone/mini-app", "*.cdx.json", "users")
    for bad, msg in (
        ('repo = "../etc"', "owner/repo"),
        ('repo = "a/b"\nteam = "nope"', "team 'nope'"),
        ('repo = "a/b"\ntoken = "x"', "unknown keys"),
    ):
        mf.write_text(f"[github.x]\n{bad}\n")
        with pytest.raises(SystemExit, match=msg):
            load_machines(mf, inv.teams)


def test_github_sboms_pull_check_upload_and_refresh(inv, tmp_path):
    from vulnflow.config import GithubSource, Machines
    from vulnflow.github import REFRESH_SECONDS, GitHub, count_packages, pull

    def bom(n: int) -> bytes:
        comps = [{"type": "library", "name": f"p{i}", "purl": f"pkg:pypi/p{i}@1"} for i in range(n)]
        return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps}).encode()

    def release(tag: str, **kw: Any) -> dict[str, Any]:
        url = f"https://github.com/someone/mini-app/releases/download/{tag}/mini.cdx.json"
        assets = [{"name": "mini.spdx.json"}, {"name": "mini.cdx.json", "browser_download_url": url}]
        return {"tag_name": tag, "draft": False, "prerelease": False, "assets": assets} | kw

    releases = [release("v2.0.0-rc1", prerelease=True), release("v1.9.0"), release("v1.8.0")]
    files = {"v1.9.0": bom(3), "v2.0.0": bom(0)}
    uploads: list[dict[str, Any]] = []

    def api(m, url, h, b):
        assert h["Accept"] == "application/vnd.github+json" and "Authorization" not in h
        return Response(200, json.dumps(releases).encode(), {})

    def download(m, url, h, b):
        assert "Authorization" not in h and "X-GitHub-Api-Version" not in h
        return Response(200, files[url.split("/")[-2]], {})

    def upload(m, url, h, b):
        uploads.append(json.loads(b))
        return Response(200, b'{"token": "t"}', {})

    t = FakeTransport(
        {
            "GET api.github.com/repos/someone/mini-app/releases?per_page=20": api,
            "GET https://github.com/someone/mini-app/releases/download/": download,
            "PUT /api/v1/bom": upload,
        }
    )
    gh, dt = GitHub(transport=t), DependencyTrack("http://dt", "k", transport=t)
    machines = Machines(
        github={"mini-app": GithubSource("mini-app", "someone/mini-app", "*.cdx.json", "users")}
    )
    state = tmp_path / "github-sboms.json"
    assert count_packages(bom(2)) == 2
    with pytest.raises(ValueError, match="CycloneDX"):
        count_packages(b'{"spdxVersion": "SPDX-2.3"}')

    res = pull(machines, inv, gh, dt, state, now=1000.0, dry_run=True)
    assert res.uploaded == ["mini-app@v1.9.0 (3 packages, mini.cdx.json) [dry run]"] and not uploads
    res = pull(machines, inv, gh, dt, state, now=1000.0)
    assert not res.errors and len(uploads) == 1  # the prerelease is skipped
    body = uploads[0]
    assert (body["projectName"], body["projectVersion"]) == ("mini-app", "v1.9.0")
    assert [x["name"] for x in body["projectTags"]] == ["team-users", "kind-app", "source-github"]
    assert json.loads(base64.b64decode(body["bom"]))["components"][0]["purl"] == "pkg:pypi/p0@1"
    # same release later that day: nothing; a day later: uploaded again (keeps prune off it)
    assert pull(machines, inv, gh, dt, state, now=2000.0).unchanged == ["mini-app@v1.9.0"]
    assert pull(machines, inv, gh, dt, state, now=2000.0, force=True).uploaded
    assert pull(machines, inv, gh, dt, state, now=2000.0 + REFRESH_SECONDS - 1).unchanged
    assert pull(machines, inv, gh, dt, state, now=2000.0 + REFRESH_SECONDS).uploaded
    assert len(uploads) == 3

    # a new release whose SBOM is empty (the bug miniflux-tui-py had): refused
    releases.insert(0, release("v2.0.0"))
    res = pull(machines, inv, gh, dt, state, now=3000.0)
    assert len(uploads) == 3 and "lists no packages; not uploaded" in res.errors[0]
    # no matching asset, and a download URL outside the repository's releases
    releases[0] = release("v2.0.0", assets=[{"name": "notes.txt"}])
    assert "no asset matching '*.cdx.json'" in pull(machines, inv, gh, dt, state).errors[0]
    evil = {"name": "x.cdx.json", "browser_download_url": "https://evil.example/x.cdx.json"}
    releases[0] = release("v2.0.0", assets=[evil])
    assert "refusing download URL" in pull(machines, inv, gh, dt, state).errors[0]
    assert len(uploads) == 3
    assert json.loads(state.read_text())["mini-app"]["tag"] == "v1.9.0"


def test_machines_github_verify(inv, tmp_path):
    mf = tmp_path / "m.toml"
    mf.write_text(
        '[github.x]\nrepo = "a/b"\nverify = { identity = "https://github.com/a/b/*@refs/tags/*" }\n'
    )
    v = load_machines(mf, inv.teams).github["x"].verify
    assert v is not None
    assert v.identity.endswith("refs/tags/*")
    assert v.issuer == "https://token.actions.githubusercontent.com"
    mf.write_text('[github.x]\nrepo = "a/b"\n')
    assert load_machines(mf, inv.teams).github["x"].verify is None
    for bad, msg in (
        ("verify = {}", "needs an identity"),
        ('verify = { identity = "x", key = "k" }', "only identity and issuer"),
        ('verify = { identity = "x", issuer = "http://i" }', "https URL"),
        ('verify = "yes"', "only identity and issuer"),
    ):
        mf.write_text(f'[github.x]\nrepo = "a/b"\n{bad}\n')
        with pytest.raises(SystemExit, match=msg):
            load_machines(mf, inv.teams)


def test_github_sboms_cosign_verification(inv, tmp_path):
    from vulnflow.config import CosignVerify, GithubSource, Machines
    from vulnflow.github import GitHub, VerifyError, cosign_verify, identity_regexp, pull

    rx = re.compile(identity_regexp("https://github.com/a/b/.github/workflows/p.yml@refs/tags/*"))
    assert rx.match("https://github.com/a/b/.github/workflows/p.yml@refs/tags/v1.0")
    assert not rx.match("https://github.com/a/b/xgithub/workflows/p.yml@refs/tags/v1")  # `.` literal
    assert not rx.match("https://github.com/a/b/.github/workflows/p.yml@refs/heads/main")
    assert not rx.match("evil https://github.com/a/b/.github/workflows/p.yml@refs/tags/v1")

    bom = json.dumps(
        {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:pypi/p@1", "name": "p"}]}
    ).encode()
    base = "https://github.com/a/b/releases/download/v1/"
    assets = [{"name": "m.cdx.json", "browser_download_url": base + "m.cdx.json"}]
    bundle_asset = {"name": "m.cdx.json.sig.bundle", "browser_download_url": base + "m.sig"}
    release = {"tag_name": "v1", "draft": False, "prerelease": False, "assets": assets}
    uploads: list[bytes] = []

    def upload(m, u, h, b):
        uploads.append(b)
        return Response(200, b"{}", {})

    t = FakeTransport(
        {
            "GET api.github.com/repos/a/b/releases?per_page=20": lambda m, u, h, b: Response(
                200, json.dumps([release]).encode(), {}
            ),
            "GET https://github.com/a/b/releases/download/v1/m.cdx.json": lambda m, u, h, b: Response(
                200, bom, {}
            ),
            "GET https://github.com/a/b/releases/download/v1/m.sig": lambda m, u, h, b: Response(
                200, b"BUNDLE", {}
            ),
            "PUT /api/v1/bom": upload,
        }
    )
    gh, dt = GitHub(transport=t), DependencyTrack("http://dt", "k", transport=t)
    ident = "https://github.com/a/b/*"
    verify = CosignVerify(ident)
    src = GithubSource("m", "a/b", "*.cdx.json", "users", verify=verify)
    machines = Machines(github={"m": src})
    state = tmp_path / "s.json"
    calls: list[tuple[Any, ...]] = []

    def good(blob, bundle, identity, issuer):
        calls.append((blob, bundle, identity, issuer))

    def bad(blob, bundle, identity, issuer):
        raise VerifyError("none of the expected identities matched")

    # no bundle among the assets: refused, nothing uploaded
    res = pull(machines, inv, gh, dt, state, verifier=good)
    assert "has no m.cdx.json.sig.bundle" in res.errors[0] and not uploads and not calls
    release["assets"] = [*assets, bundle_asset]
    # bad signature: refused with the reason, nothing uploaded, no state written
    res = pull(machines, inv, gh, dt, state, verifier=bad)
    assert "not verified, not uploaded: none of the expected" in res.errors[0]
    assert not uploads and not state.exists()
    # good signature: uploaded; the verifier saw the asset, bundle, anchored regexp and issuer
    res = pull(machines, inv, gh, dt, state, verifier=good)
    assert not res.errors and len(uploads) == 1 and "signature verified" in res.uploaded[0]
    assert calls == [(bom, b"BUNDLE", identity_regexp(ident), verify.issuer)]
    # without `verify` the verifier is never called and no bundle is needed
    machines.github["m"] = GithubSource("m", "a/b", "*.cdx.json", "users")
    release["assets"] = assets
    res = pull(machines, inv, gh, dt, state, force=True, verifier=bad)
    assert not res.errors and len(uploads) == 2

    # the real runner: without the binary it fails closed; with it, exit status decides
    with (
        patch("vulnflow.github.shutil.which", return_value=None),
        pytest.raises(VerifyError, match="not installed"),
    ):
        cosign_verify(bom, b"B", "^x$", "https://i")
    fake = subprocess.CompletedProcess([], 1, "", "error: no matching signatures\nsome detail\n")
    with (
        patch("vulnflow.github.shutil.which", return_value="/bin/cosign"),
        patch("vulnflow.github.subprocess.run", return_value=fake) as run,
    ):
        with pytest.raises(VerifyError, match="some detail"):
            cosign_verify(bom, b"B", "^x$", "https://i")
        cmd = run.call_args.args[0]
        assert cmd[1:2] == ["verify-blob"] and "--bundle" in cmd
        assert cmd[cmd.index("--certificate-identity-regexp") + 1] == "^x$"
        assert cmd[cmd.index("--certificate-oidc-issuer") + 1] == "https://i"
        run.return_value = subprocess.CompletedProcess([], 0, "Verified OK", "")
        cosign_verify(bom, b"B", "^x$", "https://i")


CONTEXT_TOML = """
[groups.web]
team = "sysadm"
hosts = ["web01", "web02", "web03"]

[hosts.web01]
exposure = "internet"
input = "public"
criticality = "high"
scans = ["system", "containers"]
[hosts.web01.images]
"nginx" = { exposure = "internet", input = "public", criticality = "high" }
"ghcr.io/acme/admin-*" = { exposure = "restricted", input = "staff" }
"ghcr.io/acme/admin-special" = { exposure = "internal" }
"*" = { exposure = "internal", criticality = "normal" }

[hosts.web02]
eol = true

[code.portal]
host = "web01"
path = "/srv/portal"
exposure = "external-auth"
criticality = "critical"
certified = true

[github.miniapp]
repo = "someone/mini-app"
team = "users"
exposure = "hostile-device"

[projects."mycalcli"]
exposure = "internal"
input = "staff"
criticality = "low"
"""


def test_machines_asset_context_never_on_a_group(inv, tmp_path):
    from vulnflow.config import AssetContext

    mf = tmp_path / "m.toml"
    mf.write_text(CONTEXT_TOML)
    m = load_machines(mf, inv.teams)
    assert m.hosts["web01"].context == AssetContext("internet", "public", "high")
    assert m.hosts["web02"].context == AssetContext(eol=True)  # its group gives it nothing
    assert m.hosts["web01"].images["nginx"].tags() == ["exposure-internet", "input-public", "crit-high"]
    assert m.code["portal"].context.tags() == [
        "exposure-external-auth",
        "crit-critical",
        "flag-certified",
    ]
    assert m.github["miniapp"].context.exposure == "hostile-device"
    assert m.projects["mycalcli"].tags() == ["exposure-internal", "input-staff", "crit-low"]
    for bad, msg in (
        ('[groups.g]\nteam = "dev"\nexposure = "internet"\nhosts = ["a"]\n', "can't be set on a group"),
        (
            '[groups.g]\nteam = "dev"\nhosts = ["a"]\n[groups.g.images]\nx = {}\n',
            "can't be set on a group",
        ),
        ('[hosts.a]\nteam = "dev"\nexposure = "public"\n', "exposure must be one of"),
        ('[hosts.a]\nteam = "dev"\neol = "yes"\n', "eol must be true or false"),
        ('[hosts.a]\nteam = "dev"\n[hosts.a.images]\nx = { team = "dev" }\n', "takes only"),
        ('[projects.x]\nowner = "me"\n', "takes only"),
    ):
        mf.write_text(bad)
        with pytest.raises(SystemExit, match=msg):
            load_machines(mf, inv.teams)


def test_context_tags_on_dependency_track_projects(inv, tmp_path):
    from vulnflow.clients import DTProject
    from vulnflow.config import AssetContext
    from vulnflow.context import apply_context, context_for, desired_tags

    mf = tmp_path / "m.toml"
    mf.write_text(CONTEXT_TOML)
    m = load_machines(mf, inv.teams)

    def proj(name: str, *tags: str, version: str = "1") -> DTProject:
        return DTProject(f"u-{name}", name, version, True, list(tags))

    def ctx(p: DTProject) -> str:
        c = context_for(m, p)
        return ",".join(c.tags()) if c else "unknown"

    assert ctx(proj("host:web01", "team-sysadm")) == "exposure-internet,input-public,crit-high"
    assert (
        ctx(proj("container:docker.io/library/nginx", "host-web01"))
        == "exposure-internet,input-public,crit-high"
    )
    assert (
        ctx(proj("container:ghcr.io/acme/admin-ui", "host-web01")) == "exposure-restricted,input-staff"
    )
    assert (
        ctx(proj("container:ghcr.io/acme/admin-special", "host-web01")) == "exposure-internal"
    )  # exact wins
    # "*" is the host's catch-all: an exact name or a longer glob wins over it
    assert ctx(proj("container:redis", "host-web01")) == "exposure-internal,crit-normal"
    assert ctx(proj("host:web03", "team-sysadm")) == "unknown"  # in machines.toml, no keys
    # an exact entry left empty (a `context --toml` stub) doesn't hide the glob or "*"
    m.hosts["web01"].images = {"ghcr.io/acme/admin-ui": AssetContext(), **m.hosts["web01"].images}
    m.hosts["web01"].images["postgres"] = AssetContext()
    assert (
        ctx(proj("container:ghcr.io/acme/admin-ui", "host-web01")) == "exposure-restricted,input-staff"
    )
    assert ctx(proj("container:postgres", "host-web01")) == "exposure-internal,crit-normal"
    assert ctx(proj("container:nginx", "host-web02")) == "unknown"  # images are per host
    assert (
        ctx(proj("code:portal", "host-web01")) == "exposure-external-auth,crit-critical,flag-certified"
    )
    assert ctx(proj("miniapp", "source-github")) == "exposure-hostile-device"
    assert ctx(proj("mycalcli", "ci-forgejo")) == "exposure-internal,input-staff,crit-low"
    assert ctx(proj("somethingelse")) == "unknown"
    # only the context tags are replaced; the others are kept
    stale = proj("host:web01", "team-sysadm", "kind-host", "exposure-internal", "crit-low")
    assert desired_tags(m, stale) == [
        "crit-high",
        "exposure-internet",
        "input-public",
        "kind-host",
        "team-sysadm",
    ]

    rows = {
        "team-sysadm": [
            {
                "uuid": "h1",
                "name": "host:web01",
                "version": "debian-13",
                "active": True,
                "tags": [{"name": "team-sysadm"}, {"name": "kind-host"}, {"name": "exposure-internal"}],
            },
            {
                "uuid": "c1",
                "name": "container:redis",
                "version": "8",
                "active": True,
                "tags": [{"name": "team-sysadm"}, {"name": "host-web02"}],
            },
            {"uuid": "old", "name": "host:web01", "version": "debian-12", "active": False, "tags": []},
        ],
    }
    patches: list[tuple[str, Any]] = []

    def by_tag(meth, url, h, b):
        tag = url.split("/tag/")[1].split("?")[0]
        data = rows.get(tag, [])
        return Response(200, json.dumps(data).encode(), {"X-Total-Count": str(len(data))})

    def patch(meth, url, h, b):
        patches.append((url.rsplit("/", 1)[1], json.loads(b)))
        return Response(200, b"{}", {})

    t = FakeTransport({"GET /api/v1/project/tag/": by_tag, "PATCH /api/v1/project/": patch})
    dt = DependencyTrack("http://dt", "k", transport=t)
    dry = apply_context(inv, m, dt)
    assert dry.changed == [
        "host:web01@debian-13: exposure-internal -> crit-high, exposure-internet, input-public"
    ]
    assert dry.unknown == ["container:redis@8 (host web02)"] and not patches
    done = apply_context(inv, m, dt, apply=True)
    assert done.changed == dry.changed and not done.errors
    assert patches == [
        (
            "h1",
            {
                "tags": [
                    {"name": n}
                    for n in (
                        "crit-high",
                        "exposure-internet",
                        "input-public",
                        "kind-host",
                        "team-sysadm",
                    )
                ]
            },
        )
    ]


def test_context_toml_for_the_unknown_projects(inv, tmp_path):
    import tomllib

    from vulnflow.clients import DTProject
    from vulnflow.context import unknown_toml

    mf = tmp_path / "m.toml"
    mf.write_text(CONTEXT_TOML)
    m = load_machines(mf, inv.teams)
    raw = tomllib.loads(CONTEXT_TOML)

    def proj(name: str, *tags: str, version: str = "1") -> DTProject:
        return DTProject(f"u-{name}-{version}", name, version, True, list(tags))

    unknown = [
        proj("host:web03", "team-sysadm"),  # only in the group: no [hosts.web03] table yet
        proj("container:docker.io/library/postgres", "host-web02", version="18.7"),
        proj("container:docker.io/library/postgres", "host-web02", version="17"),  # once
        proj("container:redis", "host-web01"),  # [hosts.web01.images] exists
        proj("container:valkey/valkey", "host-elsewhere"),
        proj("mycalcli2", "ci-forgejo"),
    ]
    text = unknown_toml(m, raw, unknown)
    assert '\n[hosts.web03]\nexposure = ""\ninput = ""\ncriticality = ""\n' in text
    assert (
        "\n[hosts.web02.images]\n"
        '"docker.io/library/postgres" = { exposure = "", input = "", criticality = "" }\n'
    ) in text
    assert text.count("docker.io/library/postgres") == 1
    assert '# add to your existing [hosts.web01.images]:\n"redis" = {' in text
    assert (
        '# on host elsewhere, which isn\'t in machines.toml\n[projects."container:valkey/valkey"]\n'
    ) in text
    assert '# from CI or upload-sbom\n[projects."mycalcli2"]\n' in text

    # where nothing exists yet, the output loads as it is: everything stays unknown
    fresh = '[groups.web]\nteam = "sysadm"\nhosts = ["web01"]\n'
    mf.write_text(fresh)
    m2 = load_machines(mf, inv.teams)
    out = unknown_toml(
        m2, tomllib.loads(fresh), [proj("host:web01"), proj("container:nginx", "host-web01")]
    )
    mf.write_text(fresh + out)
    m3 = load_machines(mf, inv.teams)
    assert not m3.hosts["web01"].context and not m3.hosts["web01"].images["nginx"]


def test_machines_schema_is_up_to_date_and_matches_the_parser(inv):
    """schemas/machines.schema.json drives editor completion (taplo); regenerate it with
    `python3 -m vulnflow schema > schemas/machines.schema.json` when this fails."""
    from pathlib import Path

    from vulnflow.config import CRITICALITIES, EXPOSURES, INPUTS
    from vulnflow.schema import machines_schema, render

    root = Path(__file__).resolve().parent.parent
    assert (root / "schemas" / "machines.schema.json").read_text() == render(inv)
    assert (
        (root / "machines.example.toml")
        .read_text()
        .startswith("#:schema ./schemas/machines.schema.json\n")
    )
    props = machines_schema(inv)["properties"]
    host = props["hosts"]["additionalProperties"]["properties"]
    assert host["exposure"]["enum"] == [*EXPOSURES, ""] and host["input"]["enum"] == [*INPUTS, ""]
    assert host["criticality"]["enum"] == [*CRITICALITIES, ""]
    group = props["groups"]["additionalProperties"]["properties"]
    assert not {"exposure", "input", "criticality", "eol", "certified", "images"} & set(group)
    assert host["team"]["enum"] == sorted(inv.teams)


def _schema_errors(value: Any, schema: dict[str, Any], where: str = "") -> list[str]:
    """The checks an editor's TOML language server makes that matter here: unknown keys
    (additionalProperties false, propertyNames enums) and enum values."""
    errors: list[str] = []
    if isinstance(value, dict):
        props = schema.get("properties") or {}
        extra = schema.get("additionalProperties", True)
        names = (schema.get("propertyNames") or {}).get("enum")
        for k, v in value.items():
            at = f"{where}.{k}" if where else k
            if names is not None and k not in names:
                errors.append(f"{at}: not one of {names}")
            if k in props:
                errors += _schema_errors(v, props[k], at)
            elif extra is False:
                errors.append(f"{at}: not allowed")
            elif isinstance(extra, dict):
                errors += _schema_errors(v, extra, at)
    elif isinstance(value, list) and isinstance(schema.get("items"), dict):
        for i, v in enumerate(value):
            errors += _schema_errors(v, schema["items"], f"{where}[{i}]")
    elif "enum" in schema and value not in schema["enum"]:
        errors.append(f"{where}: {value!r} not one of {schema['enum']}")
    return errors


def test_machines_schema_covers_every_key_the_parser_takes(inv):
    """Editors flag what the schema doesn't know (#222: containers_as and [access.*] were
    marked although the parser took them), so the schema follows the parser's key lists and
    machines.example.toml passes it."""
    import tomllib

    from vulnflow.config import _MACHINE_KEYS, CONTEXT_KEYS, MACHINE_SECTIONS, TRIAGE_KEYS
    from vulnflow.schema import machines_schema

    schema = machines_schema(inv)
    props = schema["properties"]
    assert set(props) == MACHINE_SECTIONS
    group = props["groups"]["additionalProperties"]["properties"]
    assert set(group) == _MACHINE_KEYS | {"hosts"}
    host = props["hosts"]["additionalProperties"]["properties"]
    assert set(host) == _MACHINE_KEYS | CONTEXT_KEYS | {"group", "version", "images", "packages"}
    github = props["github"]["additionalProperties"]["properties"]
    assert set(github) == {"repo", "asset", "team", "verify"} | CONTEXT_KEYS
    assert set(props["triage"]["additionalProperties"]["properties"]) == TRIAGE_KEYS
    example = tomllib.loads(
        (Path(__file__).resolve().parent.parent / "machines.example.toml").read_text()
    )
    assert {"access", "groups", "hosts"} <= set(example)
    assert _schema_errors(example, schema) == []
    bad = {"hosts": {"x": {"containers_as": "nobody", "colour": "red"}}, "access": {"ghosts": {}}}
    assert _schema_errors(bad, schema) == [
        "hosts.x.containers_as: 'nobody' not one of ['user', 'root']",
        "hosts.x.colour: not allowed",
        "access.ghosts: not allowed",
    ]


def test_assess_threat_times_context_matrix():
    from vulnflow.config import AssetContext as C
    from vulnflow.priority import assess

    rules = PriorityRules()
    kev = Signals("CVE-1", kev=True)
    hot = Signals("CVE-2", epss=0.5)
    high = Signals("CVE-3")  # with CVSS 8
    other = Signals("CVE-4")  # with CVSS 5

    def tier(sig, cvss, ctx=None, vector="", laptop=False):
        return assess(cvss, sig, rules, ctx, vector, laptop).tier

    # the matrix in docs/exposure.md; no context = the internal column = the old tiers
    cols = [C("internet"), C("external-auth"), C("internal"), C("restricted", "staff")]
    assert [tier(kev, 9.8, c) for c in cols] == [1, 1, 1, 2]
    assert [tier(hot, 5.0, c) for c in cols] == [1, 2, 2, 3]
    assert [tier(high, 8.0, c) for c in cols] == [2, 3, 3, 4]
    assert [tier(other, 5.0, c) for c in cols] == [3, 4, 4, 4]
    assert [tier(x, c) for x, c in ((kev, 9.8), (hot, 5.0), (high, 8.0), (other, 5.0))] == [1, 2, 3, 4]
    # public input and hostile-device count as internet
    assert tier(high, 8.0, C("restricted", "public")) == 2
    assert tier(high, 8.0, C("hostile-device")) == 2
    # criticality: critical/high one step up, low one down; KEV on critical is always P1
    assert tier(high, 8.0, C("internal", criticality="critical")) == 2
    assert tier(high, 8.0, C("internal", criticality="low")) == 4
    assert tier(kev, 9.8, C("restricted", "staff", "critical")) == 1
    assert tier(kev, 9.8, C("restricted", "staff", "high")) == 1
    assert tier(kev, 9.8, C("restricted", "staff", "low")) == 3
    # criticality without exposure still counts
    assert tier(high, 8.0, C(criticality="critical")) == 2
    # the attack vector: a local bug on an internet host ranks as restricted
    net = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    local = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    adjacent = "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    browser = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
    assert tier(high, 8.0, C("internet"), net) == 2
    assert tier(high, 8.0, C("internet"), local) == 4
    assert tier(high, 8.0, C("internet"), adjacent) == 3
    # a laptop: internal, but a network bug that needs a user to open something is internet
    assert tier(high, 8.0, C("internal"), browser, laptop=True) == 2
    assert tier(high, 8.0, C("internal"), browser, laptop=False) == 3
    assert tier(high, 8.0, C("internal"), net, laptop=True) == 3
    v = assess(8.0, high, rules, C("internet", criticality="critical"), net)
    assert v.tier == 1 and v.reasons == ["CVSS 8.0 >= 7.0", "no EPSS yet", "internet", "critical asset"]
    lv = assess(8.0, high, rules, C("internet"), local).reasons
    assert lv[-2:] == ["internet", "local access needed (AV:L)"]


def test_rank_findings_with_context_tags_and_cached_vectors(inv, tmp_path):
    from vulnflow.clients import DTProject
    from vulnflow.ranking import VectorCache, context_from_tags, rank_finding, rank_findings

    ctx, laptop = context_from_tags(["team-users", "kind-laptop", "exposure-internal", "crit-high"])
    assert ctx is not None and (ctx.exposure, ctx.criticality, laptop) == ("internal", "high", True)
    assert context_from_tags(["team-dev", "exposure-bogus"]) == (None, False)

    asked: list[str] = []

    def vuln(m, url, h, b):
        vid = url.rsplit("/", 1)[1]
        asked.append(vid)
        vec = {"CVE-1": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}.get(vid, "")
        return Response(200, json.dumps({"vulnId": vid, "cvssV3Vector": vec}).encode(), {})

    t = FakeTransport({"GET /api/v1/vulnerability/source/": vuln})
    dt = DependencyTrack("http://dt", "k", transport=t)
    clock = [1000.0]
    vectors = VectorCache(dt, tmp_path / "v.json", now=lambda: clock[0])

    def finding(vid: str, cvss: float, epss: float | None = None) -> dict[str, Any]:
        v = {"vulnId": vid, "source": "NVD", "severity": "HIGH", "cvssV3BaseScore": cvss}
        if epss is not None:
            v["epssScore"] = epss
        return {"component": {"name": "lib", "version": "1"}, "vulnerability": v}

    web = DTProject("p1", "host:web", "1", True, ["team-sysadm", "exposure-internet", "crit-high"])
    bare = DTProject("p2", "host:bare", "1", True, ["team-sysadm"])
    verdict, cvss, epss = rank_finding(web, finding("CVE-2", 8.0, 0.3), inv.rules, set(), vectors)
    assert (verdict.tier, cvss, epss) == (1, 8.0, 0.3)  # EPSS from DT, internet, high asset
    assert rank_finding(web, finding("CVE-1", 8.0), inv.rules, set(), vectors)[0].tier == 3  # AV:L
    assert rank_finding(bare, finding("CVE-1", 8.0), inv.rules, {"CVE-1"}, vectors)[0].tier == 1
    assert asked == ["CVE-2", "CVE-1"]  # no context, no vector needed: the bare host asks nothing
    # cached on disk: a new cache doesn't ask again, until the entry is 30 days old
    vectors.save()
    again = VectorCache(dt, tmp_path / "v.json", now=lambda: clock[0])
    assert again.get("NVD", "CVE-1").startswith("CVSS:3.1/AV:L") and asked == ["CVE-2", "CVE-1"]
    clock[0] += 31 * 86400
    assert again.get("NVD", "CVE-1") and asked[-1] == "CVE-1" and len(asked) == 3
    # DT down: ranking goes on without the vector, and says so once
    broken = VectorCache(
        DependencyTrack("http://dt", "k", transport=FakeTransport({})), tmp_path / "x.json"
    )
    assert broken.get("NVD", "CVE-9") == "" and len(broken.errors) <= 1

    dtp = DependencyTrack("http://dt", "k", transport=_report_portfolio())
    errors: list[str] = []
    ranked = rank_findings(inv, dtp, {"CVE-2026-0004"}, None, errors)
    assert not errors and ranked[0].vuln_id == "CVE-2026-0004" and ranked[0].tier == 1
    assert [r.tier for r in ranked] == sorted(r.tier for r in ranked)


_GO_NOTE = (
    "Grafana: Path traversal in github.com/grafana/grafana.  NOTE: The source advisory for this "
    "report contains additional versions that could not be automatically mapped to standard Go "
    "module versions.  (If this is causing false-positive reports from vulnerability scanners, "
    "please suggest an edit to the report.)"
)
_GRAFANA = "pkg:golang/github.com/grafana/grafana"


def _github_record(*ranges):
    """DT's GITHUB record of an advisory (affectedComponents as seen live, 2026-12-02)."""
    keys = (
        "versionStartIncluding",
        "versionStartExcluding",
        "versionEndIncluding",
        "versionEndExcluding",
    )
    acs = [
        {"identityType": "PURL", "identity": ident, "versionType": "RANGE",
         **{k: v for k, v in zip(keys, bounds, strict=True) if v}}
        for ident, *bounds in ranges
    ]  # fmt: skip
    return {"vulnId": "GHSA", "affectedComponents": acs}


def test_unmapped_go_advisory_checked_against_github_ranges():
    """#210: OSV GO-* records with the "could not be mapped" note match every Grafana
    version; the GitHub advisory's ranges decide."""
    from vulnflow.gomap import compact_ranges, is_unmapped, unmapped_reason

    assert is_unmapped({"vulnId": "GO-2026-6545", "description": _GO_NOTE})
    assert not is_unmapped({"vulnId": "GHSA-x", "description": _GO_NOTE})
    assert not is_unmapped({"vulnId": "GO-2026-1", "description": "A plain report."})

    records = {
        # real Grafana ranges (GHSA-9493-h4f5-633x) and a commit pseudo-version range
        "GHSA-real": _github_record(
            (_GRAFANA, "", "", "", "1.9.2-0.20260616075434-82ef13993059"),
            (_GRAFANA, "12.4.0", "", "", "12.4.4"),
            (_GRAFANA, "13.0.0", "", "", "13.0.2"),
            ("pkg:golang/github.com/other/thing", "0", "", "", ""),  # another package
        ),
        "GHSA-odd": _github_record((_GRAFANA, "", "", "", "next-release")),
    }

    def ranges_of(ghsa):
        return compact_ranges(records[ghsa]) if ghsa in records else None

    purl = f"{_GRAFANA}@13.3.2"
    ids = {"GO-2026-6545", "CVE-2026-10601", "GHSA-real"}
    assert unmapped_reason(purl, "13.3.2", ids, ranges_of) == (
        "Go advisory with unmapped versions; GitHub GHSA-real ranges don't include 13.3.2"
    )
    assert unmapped_reason(purl, "13.0.1", ids, ranges_of) == ""  # in a real range: keep
    assert unmapped_reason(purl, "v12.4.3", ids, ranges_of) == ""
    assert unmapped_reason(purl, "13.3.2", {"GO-1", "GHSA-gone"}, ranges_of) == (
        "Go advisory with unmapped versions; no GitHub ranges to check"
    )
    # a bound or version that can't be ordered: keep it, never hide on a guess
    assert unmapped_reason(purl, "13.3.2", {"GHSA-odd"}, ranges_of) == ""
    assert unmapped_reason(purl, "main", ids, ranges_of) == ""


def test_ranking_caps_unmapped_go_advisories_at_p4(inv, tmp_path):
    from vulnflow.clients import DTProject
    from vulnflow.ranking import VectorCache, rank_finding

    asked: list[str] = []
    github = {"GHSA-real": _github_record((_GRAFANA, "13.0.0", "", "", "13.0.2"))}

    def vuln(m, url, h, b):
        src, vid = url.split("/source/")[1].split("/vuln/")
        asked.append(f"{src}/{vid}")
        if vid in github:
            return Response(200, json.dumps(github[vid]).encode(), {})
        return Response(404, b"", {})

    dt = DependencyTrack("http://dt", "k", transport=FakeTransport({"GET /api/v1/vulnerability/": vuln}))
    vectors = VectorCache(dt, tmp_path / "v.json")

    def finding(version, epss=0.97):
        aliases = [{"ghsaId": "GHSA-real"}, {"cveId": "CVE-2024-9264"}]
        v = {"vulnId": "GO-2024-3215", "source": "OSV", "severity": "UNASSIGNED", "epssScore": epss,
             "description": _GO_NOTE, "aliases": aliases}  # fmt: skip
        return {"component": {"name": "github.com/grafana/grafana", "version": version,
                              "purl": f"{_GRAFANA}@{version}"}, "vulnerability": v}  # fmt: skip

    p = DTProject("p1", "container:grafana", "13.3.2", True, ["team-dev"])
    verdict = rank_finding(p, finding("13.3.2"), inv.rules, set(), vectors)[0]
    assert verdict.tier == 4  # EPSS 0.97 alone made it P2 (seen live)
    assert verdict.reasons[-1] == (
        "Go advisory with unmapped versions; GitHub GHSA-real ranges don't include 13.3.2"
    )
    assert rank_finding(p, finding("13.0.1"), inv.rules, set(), vectors)[0].tier < 4  # in range
    assert rank_finding(p, finding("13.3.2"), inv.rules, {"GO-2024-3215"}, vectors)[0].tier == 1  # KEV
    assert rank_finding(p, finding("13.3.2"), inv.rules, set(), None)[0].tier < 4  # no cache, no check
    assert asked == ["GITHUB/GHSA-real"]  # read once; the vector and ranges share the entry
    # cached on disk with the ranges; an entry from before ranges were kept is read again
    vectors.save()
    again = VectorCache(dt, tmp_path / "v.json")
    assert again.ranges("GITHUB", "GHSA-real") == [[_GRAFANA, "13.0.0", "", "", "13.0.2"]]
    assert len(asked) == 1
    (tmp_path / "old.json").write_text(json.dumps({"GITHUB/GHSA-real": {"v": "", "at": 9e12}}))
    old = VectorCache(dt, tmp_path / "old.json", now=lambda: 9e12)
    assert old.get("GITHUB", "GHSA-real") == "" and len(asked) == 1  # the vector is still good
    assert old.ranges("GITHUB", "GHSA-real") and len(asked) == 2
    assert old.ranges("GITHUB", "GHSA-gone") is None  # no such record in DT


def test_ranking_packages_severity_fallback_and_criticality_only_on_threats(inv, tmp_path):
    from vulnflow.clients import DTProject
    from vulnflow.config import AssetContext as C
    from vulnflow.priority import assess
    from vulnflow.ranking import rank_finding

    rules = PriorityRules()
    # criticality lifts a real threat, not a finding with nothing behind it
    other = Signals("CVE-4")
    assert assess(5.0, other, rules, C("internet", criticality="critical")).tier == 3
    assert assess(None, other, rules, C("internet", criticality="high")).tier == 3
    assert assess(8.0, Signals("CVE-3"), rules, C("internet", criticality="high")).tier == 1

    mf = tmp_path / "m.toml"
    mf.write_text(
        '[hosts.web]\nteam = "sysadm"\nexposure = "internal"\ncriticality = "high"\n'
        '[hosts.web.packages]\n"nginx" = { exposure = "internet", input = "public" }\n'
        '"golang.org/x/*" = { exposure = "restricted" }\n"acl" = {}\n'
    )
    m = load_machines(mf, inv.teams)
    host = DTProject(
        "h", "host:web", "debian-13", True, ["team-sysadm", "exposure-internal", "crit-high"]
    )

    def finding(component: str, severity: str, cvss: float | None = None) -> dict[str, Any]:
        v: dict[str, Any] = {"vulnId": "GO-2026-1", "source": "OSV", "severity": severity}
        if cvss is not None:
            v["cvssV3BaseScore"] = cvss
        return {"component": {"name": component}, "vulnerability": v}

    # no CVSS score: Dependency-Track's severity stands in, and says so
    nginx, cvss, _ = rank_finding(host, finding("nginx", "HIGH"), rules, set(), None, m)
    assert cvss is None and nginx.tier == 1  # HIGH as 7.5, internet (package), high asset
    assert nginx.reasons == [
        "severity HIGH (no CVSS score)",
        "no EPSS yet",
        "internet",
        "high asset",
        "package 'nginx' in machines.toml",
    ]
    # the rest of the host: its own context; an empty package entry changes nothing
    acl, _, _ = rank_finding(host, finding("acl", "HIGH"), rules, set(), None, m)
    assert acl.tier == 2 and "package" not in " ".join(acl.reasons)  # internal, high asset
    xnet, _, _ = rank_finding(host, finding("golang.org/x/net", "HIGH"), rules, set(), None, m)
    assert xnet.tier == 3 and "package 'golang.org/x/*' in machines.toml" in xnet.reasons
    # MEDIUM and below don't stand in for a score; without machines.toml no packages apply
    med, _, _ = rank_finding(host, finding("nginx", "MEDIUM"), rules, set(), None, m)
    assert med.tier == 3 and med.reasons[0].startswith("no CVSS")  # internet "other": P3
    assert "high asset" not in med.reasons  # nothing behind it: criticality doesn't lift it
    assert rank_finding(host, finding("nginx", "HIGH"), rules, set(), None)[0].tier == 2
    # packages are per host and refused on a group
    mf.write_text('[groups.g]\nteam = "dev"\nhosts = ["a"]\n[groups.g.packages]\nx = {}\n')
    with pytest.raises(SystemExit, match="can't be set on a group"):
        load_machines(mf, inv.teams)


def test_dojo_tiers_desired_patch():
    from vulnflow.dojo_tiers import desired

    sla = {"p1": 7, "p2": 30, "p3": 90}
    kev = {"cveID": "CVE-1", "dateAdded": "2026-11-20", "knownRansomwareCampaignUse": "Known"}
    new = {"id": 1, "date": "2026-11-26", "tags": ["team-dev", "host-h1"]}
    assert desired(new, 1, kev, sla) == {
        "tags": ["host-h1", "team-dev", "tier-p1"],
        "known_exploited": True,
        "ransomware_used": True,
        "kev_date": "2026-11-20",
        "planned_remediation_date": "2026-12-03",
    }
    # in line already: nothing to send
    done = {**new, "tags": ["host-h1", "team-dev", "tier-p1"], "known_exploited": True}
    done |= {"ransomware_used": True, "kev_date": "2026-11-20", "planned_remediation_date": "2026-12-03"}
    assert desired(done, 1, kev, sla) == {}
    # the tier rose from P2: tag replaced, our date (date + 30) moved to date + 7
    was_p2 = {
        "id": 2,
        "date": "2026-11-01",
        "tags": ["tier-p2"],
        "planned_remediation_date": "2026-12-01",
    }
    assert desired(was_p2, 1, None, sla) == {
        "tags": ["tier-p1"],
        "planned_remediation_date": "2026-11-08",
    }
    # a date someone set by hand stays
    by_hand = {**was_p2, "planned_remediation_date": "2027-01-15"}
    assert "planned_remediation_date" not in desired(by_hand, 1, None, sla)
    # P4 has no SLA: our date is cleared; a finding that left KEV loses the flags
    p4 = {"id": 3, "date": "2026-11-01", "tags": ["tier-p3"], "planned_remediation_date": "2027-01-30"}
    p4 |= {"known_exploited": True, "kev_date": "2026-10-01"}
    assert desired(p4, 4, None, sla) == {
        "tags": ["tier-p4"],
        "known_exploited": False,
        "kev_date": None,
        "planned_remediation_date": None,
    }


def test_dojo_tiers_applied_after_reimport(inv):
    from vulnflow.clients import DefectDojo, DTProject
    from vulnflow.dojo_tiers import apply_tiers
    from vulnflow.ranking import Ranker

    def dt_finding(matrix: str, vid: str, cvss: float) -> dict[str, Any]:
        v = {"vulnId": vid, "source": "NVD", "severity": "HIGH", "cvssV3BaseScore": cvss}
        return {"component": {"name": "lib"}, "vulnerability": v, "matrix": matrix}

    fpf = json.dumps(
        {"findings": [dt_finding("p:c1:v1", "CVE-1", 9.8), dt_finding("p:c2:v2", "CVE-2", 5.0)]}
    ).encode()
    dd_rows = [
        {"id": 11, "unique_id_from_tool": "p:c1:v1", "date": "2026-11-26", "tags": ["team-dev"]},
        {"id": 12, "unique_id_from_tool": "p:c2:v2", "date": "2026-11-26", "tags": ["tier-p4"]},
        {"id": 13, "unique_id_from_tool": "other", "date": "2026-11-26", "tags": []},
    ]
    patches: list[tuple[str, Any]] = []
    pages = {
        "findings/?test=7&limit=500": {
            "results": dd_rows[:2],
            "next": "http://dd/api/v2/findings/?test=7&limit=500&offset=2",
        },
        "offset=2": {"results": dd_rows[2:], "next": None},
    }

    def get(m, url, h, b):
        key = "offset=2" if "offset=2" in url else "findings/?test=7&limit=500"
        return Response(200, json.dumps(pages[key]).encode(), {})

    def patch(m, url, h, b):
        patches.append((url.rstrip("/").rsplit("/", 1)[1], json.loads(b)))
        return Response(200, b"{}", {})

    t = FakeTransport({"GET /api/v2/findings/": get, "PATCH /api/v2/findings/": patch})
    dojo = DefectDojo("http://dd", "k", transport=t)
    p = DTProject("p", "host:web", "13", True, ["team-sysadm", "exposure-internet"])
    ranker = Ranker(inv.rules, {"CVE-1": {"cveID": "CVE-1", "dateAdded": "2026-11-20"}})
    assert apply_tiers(dojo, 7, p, fpf, ranker) == (2, 2)  # both pages read, "other" skipped
    assert patches == [
        # CVE-1: in KEV -> P1, with the KEV fields and date + 7
        (
            "11",
            {
                "tags": ["team-dev", "tier-p1"],
                "known_exploited": True,
                "kev_date": "2026-11-20",
                "planned_remediation_date": "2026-12-03",
            },
        ),
        # CVE-2: CVSS 5 on an internet host -> P3 (was tagged P4): tag and date + 90
        ("12", {"tags": ["tier-p3"], "planned_remediation_date": "2027-02-24"}),
    ]


def test_dt_to_dojo_sets_tiers_after_the_reimport(inv):
    from vulnflow.clients import DefectDojo
    from vulnflow.ranking import Ranker

    finding = {
        "component": {"name": "lib"},
        "vulnerability": {"vulnId": "CVE-1", "severity": "HIGH", "cvssV3BaseScore": 8.0},
        "matrix": "p1:c:v",
    }

    def by_tag(m, url, h, b):
        if "/tag/team-sysadm" not in url:
            return Response(200, b"[]", {"X-Total-Count": "0"})
        row = {
            "uuid": "p1",
            "name": "host:web",
            "version": "13",
            "active": True,
            "tags": [{"name": "team-sysadm"}],
        }
        return Response(200, json.dumps([row]).encode(), {"X-Total-Count": "1"})

    patched: list[Any] = []

    def patch(m, url, h, b):
        patched.append(json.loads(b))
        return Response(200, b"{}", {})

    t = FakeTransport(
        {
            "GET /api/v1/project/tag/": by_tag,
            "GET /export": {"version": "1.2", "findings": [finding]},
            "POST /reimport-scan/": {"test_id": 7, "statistics": {"after": {"total": {"active": 1}}}},
            "GET /api/v2/findings/": {
                "results": [
                    {"id": 5, "unique_id_from_tool": "p1:c:v", "date": "2026-11-26", "tags": []}
                ],
                "next": None,
            },
            "PATCH /api/v2/findings/5/": patch,
        }
    )
    ranker = Ranker(inv.rules, record=[])
    rep = dt_to_dojo(
        inv,
        DependencyTrack("http://dt", "k", transport=t),
        DefectDojo("http://dd", "k", transport=t),
        ranker=ranker,
    )
    assert not rep.errors
    assert rep.done[0] == "host:web@13 -> Sysadmin (active findings: 1, tiers: 1 of 1 updated)"
    assert patched == [{"tags": ["tier-p3"], "planned_remediation_date": "2027-02-24"}]
    # the round's verdicts, with the owning team, for finding-watch
    assert ranker.record is not None
    assert [(r.team, r.project, r.vuln_id, r.tier) for r in ranker.record] == [
        ("sysadm", "host:web", "CVE-1", 3)
    ]


def _ranked(**kw: Any) -> Any:
    from vulnflow.ranking import Ranked

    base: dict[str, Any] = {
        "team": "sysadm",
        "project": "host:web",
        "project_version": "13",
        "component": "openssl",
        "version": "3.0.1",
        "vuln_id": "CVE-2026-1",
        "severity": "CRITICAL",
        "tier": 1,
        "tier_name": "P1 Act",
        "reasons": ["in CISA KEV", "internet-facing"],
        "cvss": 9.8,
        "epss": 0.5,
        "kev": True,
        "criticality": "critical",
        "title": "OpenSSL overflow",
    }
    return Ranked(**(base | kw))


def test_finding_watch_notifies_once_per_channel(inv, tmp_path):
    from vulnflow.findwatch import EXPIRE_SECONDS, MAX_LINES, watch

    state = tmp_path / "findings-notified.json"
    sent: dict[str, list[str]] = {"team": [], "soc": [], "page": []}
    fail: set[str] = set()

    def sender(channel: str):
        def send(text: str) -> None:
            if channel in fail:
                raise OSError("webhook down")
            sent[channel].append(text)

        return send

    senders = {c: sender(c) for c in sent}
    old = _ranked(vuln_id="CVE-2026-0", criticality="normal")
    # first run: everything open is recorded, nothing posted
    res = watch(inv, [old], state, senders, now=1000.0)
    assert res.baseline == {"team": 1, "soc": 1} and not any(sent.values())

    p1 = _ranked()  # P1 on a critical asset: team, SOC and paging
    p2 = _ranked(
        team="dev", project="app", vuln_id="CVE-2026-2", tier=2, tier_name="P2 Attend", kev=False
    )
    p3 = _ranked(team="dev", project="app", vuln_id="CVE-2026-3", tier=3, tier_name="P3 Track")
    res = watch(inv, [old, p1, p2, p3], state, senders, opencve_url="http://oc/", now=2000.0)
    assert not res.errors
    assert {c: [n.finding.vuln_id for n in ns] for c, ns in res.sent.items()} == {
        "team": ["CVE-2026-2", "CVE-2026-1"],  # one message per team, by team name
        "soc": ["CVE-2026-1"],
        "page": ["CVE-2026-1"],
    }
    # one team message per team, with the mention; the same line format as alerts
    assert len(sent["team"]) == 2
    assert sent["team"][0].startswith("@dev 1 new finding(s) to act on for team dev")
    assert sent["team"][1] == (
        "@sysadm 1 new finding(s) to act on for team sysadm\n"
        "- [P1 Act] CVE-2026-1: OpenSSL overflow\n"
        "  new finding: openssl 3.0.1 in host:web@13, critical asset, CVSS 9.8, EPSS 0.500: "
        "in CISA KEV; internet-facing · [OpenCVE](http://oc/cve/CVE-2026-1)"
    )
    assert sent["soc"][0].startswith("SOC: 1 new finding(s)") and ", team sysadm," in sent["soc"][0]
    assert sent["page"][0].startswith("PAGE: 1 P1 finding(s) on critical assets")

    # the next round (a new project version included): nothing again
    for c in sent:
        sent[c].clear()
    res = watch(inv, [old, p1, replace(p2, project_version="2.0"), p3], state, senders, now=3000.0)
    assert not res.sent and not res.baseline and not any(sent.values())

    # P2 -> P1 on a critical asset: team again (more serious), SOC and paging for the first time
    up = replace(p2, tier=1, tier_name="P1 Act")
    fail.add("page")  # paging down: retried next round, the others not repeated
    res = watch(inv, [old, p1, up, p3], state, senders, now=4000.0)
    assert res.errors == ["page delivery failed: webhook down"]
    assert "more serious (was P2): openssl 3.0.1 in app@13" in sent["team"][0]
    assert len(sent["team"]) == len(sent["soc"]) == 1 and not sent["page"]
    fail.clear()
    res = watch(inv, [old, p1, up, p3], state, senders, now=5000.0)
    assert list(res.sent) == ["page"] and len(sent["page"]) == 1 and len(sent["team"]) == 1

    # not seen at P1/P2 for 30 days: dropped, and new again when it comes back
    watch(inv, [old, up], state, senders, now=5000.0 + EXPIRE_SECONDS + 1)
    assert "host:web|openssl|CVE-2026-1" not in json.loads(state.read_text())
    res = watch(inv, [old, p1, up], state, senders, now=5000.0 + EXPIRE_SECONDS + 2)
    assert [n.finding.vuln_id for n in res.sent["page"]] == ["CVE-2026-1"]

    # a channel without a webhook records instead of posting, so a later one doesn't flood
    many = [_ranked(vuln_id=f"CVE-2027-{i}") for i in range(MAX_LINES + 5)]
    res = watch(inv, many, state, {"team": senders["team"], "soc": None, "page": None}, now=9e9)
    assert res.baseline == {"soc": MAX_LINES + 5, "page": MAX_LINES + 5}
    assert sent["team"][-1].endswith("(+5 more; DefectDojo tags tier-p1/tier-p2)")
    res = watch(inv, many, state, senders, now=9e9)
    assert not res.sent and not res.baseline

    # dry run: reported, nothing posted or recorded
    before = state.read_text()
    res = watch(inv, [_ranked(vuln_id="CVE-2028-1")], state, senders, now=9e9, dry_run=True)
    assert set(res.sent) == {"team", "soc", "page"} and state.read_text() == before


def test_finding_watch_holds_back_nvd_every_version_matches(inv, tmp_path, monkeypatch, capsys):
    """NVD listing every version of a product for an old CVE is a data error (`disputed`
    flags it ANY-VERSION): finding-watch doesn't post it, from the cached NVD index only."""
    from vulnflow.__main__ import _finding_watch
    from vulnflow.disputed import INDEX_FORMAT, NvdFeeds
    from vulnflow.findwatch import STATE_FILE, watch

    index = tmp_path / "nvd" / "nvdcve-2.0-2010.flags.json"
    index.parent.mkdir(parents=True)
    index.write_text(
        json.dumps(
            {
                "format": INDEX_FORMAT,
                "sha256": "x",
                "ids": ["CVE-2010-1179"],
                "flags": {},
                "anyver": {"CVE-2010-1179": ["2010-04-05", ["apple:safari"]]},
            }
        )
    )
    os.utime(index, (0, 0))  # however old: offline never refreshes it
    t = FakeTransport({})
    nvd = NvdFeeds(tmp_path, transport=t, offline=True)
    assert nvd.any_version("CVE-2010-1179") == ("2010-04-05", {"apple:safari"})
    assert nvd.any_version("CVE-2024-1") is None  # no index for 2024: no answer, no download
    assert t.calls == []

    safari = "cpe:2.3:a:apple:safari:27.2:*:*:*:*:*:*:*"
    bad = _ranked(vuln_id="CVE-2010-1179", component="Safari", version="27.2", cpe=safari)
    ghsa = _ranked(vuln_id="GHSA-xxxx", aliases=["CVE-2010-1179"], component="Safari", cpe=safari,
                   project="host:mac")  # fmt: skip
    other = _ranked(vuln_id="CVE-2010-1179", component="iOS", cpe="cpe:2.3:o:apple:iphone_os:1")
    real = _ranked(vuln_id="CVE-2026-9")

    # watch(): a held finding isn't posted or recorded
    state = tmp_path / "w.json"
    state.write_text("{}")  # not a first run
    sent: list[str] = []
    res = watch(
        inv, [bad, real], state, {"team": sent.append}, hold=lambda r: "nvd" if r is bad else None
    )
    assert [(r.vuln_id, why) for r, why in res.held] == [("CVE-2010-1179", "nvd")]
    assert [n.finding.vuln_id for n in res.sent["team"]] == ["CVE-2026-9"]
    assert "host:web|Safari|CVE-2010-1179" not in json.loads(state.read_text())

    # the CLI: NVD's own id or a GHSA's CVE alias, only for the component NVD lists
    (tmp_path / STATE_FILE).write_text("{}")
    sent.clear()
    monkeypatch.setenv("VULNFLOW_CHAT_WEBHOOK", "http://chat.test/hooks/x")
    monkeypatch.setattr("vulnflow.receiver.chat_sender", lambda url: sent.append)
    assert _finding_watch(inv, [bad, ghsa, other, real], tmp_path, dry_run=False) == 0
    out = capsys.readouterr().out
    assert out.count("held  finding-watch") == 2
    assert "NVD lists apple:safari as vulnerable in every version" in out
    assert "CVE-2010-1179" in sent[0] and "iOS" in sent[0] and "Safari" not in sent[0]


def test_finding_watch_routes_noisy_products_to_their_channel(inv, tmp_path):
    """[chat.*] as in the receiver: kernel findings leave the team channel for #linux, one
    line per vulnerability naming every host; SOC and paging are unaffected."""
    from vulnflow.config import ChatChannel, cpe_vendor_product
    from vulnflow.findwatch import watch

    assert cpe_vendor_product("cpe:2.3:o:linux:linux_kernel:7.3.6:*:*:*:*:*:*:*") == (
        "linux",
        "linux_kernel",
    )
    assert cpe_vendor_product("") is None and cpe_vendor_product("cpe:/o:linux") is None
    state = tmp_path / "findings-notified.json"
    sent: dict[str, list[str]] = {"team": [], "soc": [], "page": [], "chat:linux": []}
    senders: dict[str, Any] = {c: sent[c].append for c in sent}
    linux = ChatChannel("linux", ["linux:linux_kernel"])
    cpe = "cpe:2.3:o:linux:linux_kernel:7.3.6:*:*:*:*:*:*:*"

    def kernel(host: str, vid: str, **kw: Any) -> Any:
        base: dict[str, Any] = {
            "project": f"host:{host}",
            "project_version": "debian-13",
            "component": "linux_kernel",
            "version": "7.3.6",
            "vuln_id": vid,
            "tier": 2,
            "tier_name": "P2 Attend",
            "criticality": "normal",
            "cpe": cpe,
        }
        return _ranked(**(base | kw))

    old = [kernel(h, "CVE-2026-10") for h in ("a", "b")]
    # recorded before the channel existed (team channel): not announced again in #linux
    watch(inv, old, state, {"team": senders["team"]}, now=1000.0)
    watch(inv, old, state, {"team": senders["team"]}, now=1500.0)
    assert not sent["team"]

    new = [kernel("a", "CVE-2026-11"), kernel("b", "CVE-2026-11", team="dev")]
    p1 = kernel("c", "CVE-2026-12", tier=1, tier_name="P1 Act", criticality="critical")
    other = _ranked(vuln_id="CVE-2026-13", tier=2, tier_name="P2 Attend", criticality="normal")
    res = watch(inv, [*old, *new, p1, other], state, senders, now=2000.0, channels=[linux])
    assert not res.errors
    assert [n.finding.vuln_id for n in res.sent["team"]] == ["CVE-2026-13"]
    assert sorted(n.finding.vuln_id for n in res.sent["chat:linux"]) == [
        "CVE-2026-11",
        "CVE-2026-11",
        "CVE-2026-12",
    ]
    (msg,) = sent["chat:linux"]
    assert msg.startswith("#linux: 2 new finding(s) in Dependency-Track")
    assert "linux_kernel 7.3.6 in host:a@debian-13, host:b@debian-13" in msg
    assert ", teams dev, sysadm," in msg and "@sysadm" not in msg
    assert all("linux_kernel" not in t for t in sent["team"])
    # SOC and paging still get the P1
    assert [n.finding.vuln_id for n in res.sent["soc"]] == ["CVE-2026-12"]
    assert [n.finding.vuln_id for n in res.sent["page"]] == ["CVE-2026-12"]
    # nothing twice; and without the channel's webhook the next one goes to the team channel
    res = watch(inv, [*old, *new, p1, other], state, senders, now=3000.0, channels=[linux])
    assert not res.sent
    later = kernel("a", "CVE-2026-14")
    no_hook = {c: s for c, s in senders.items() if c != "chat:linux"}
    res = watch(inv, [later], state, no_hook, now=4000.0, channels=[linux])
    assert [n.finding.vuln_id for n in res.sent["team"]] == ["CVE-2026-14"]
    # min_tier: a P2 isn't posted to a P1-only channel, nor in team chat
    strict = ChatChannel("linux", ["linux:linux_kernel"], min_tier=1)
    res = watch(inv, [kernel("a", "CVE-2026-15")], state, senders, now=5000.0, channels=[strict])
    assert not res.sent


def test_finding_watch_survives_a_broken_record(inv, tmp_path, caplog):
    from vulnflow.findwatch import watch

    state = tmp_path / "findings-notified.json"
    sent: list[str] = []
    for junk in ("{trunc", '["a"]', '{"k": {"team": "x"}}'):
        state.write_text(junk)
        res = watch(inv, [_ranked()], state, {"team": sent.append}, now=1000.0)
        # treated as a first run: recorded, not posted, and a valid file written back
        assert res.baseline["team"] == 1 and not sent and not res.errors
        assert "host:web|openssl|CVE-2026-1" in json.loads(state.read_text())
    assert "unreadable" in caplog.text
    # a record that can't be saved is an error for the round, not a crash
    state.unlink()
    state.mkdir()
    res = watch(inv, [_ranked()], state, {"team": sent.append}, now=2000.0)
    assert res.errors and "could not save" in res.errors[0]


def test_finding_watch_page_formats():
    from vulnflow.findwatch import page_sender

    t = FakeTransport({"POST ntfy.example/": {}, "POST hooks.example/": {}})
    with patch("vulnflow.findwatch.Http") as http:
        http.side_effect = lambda url, timeout, **kw: Http(url, transport=t, timeout=timeout, **kw)
        page_sender("https://ntfy.example/vulnflow", "text")("PAGE: x")
        page_sender("https://hooks.example/p")("PAGE: y")
    (m1, u1, h1, b1), (m2, u2, _, b2) = t.calls
    assert m1 == m2 == "POST"
    assert (u1, b1, h1["Priority"]) == ("https://ntfy.example/vulnflow", b"PAGE: x", "urgent")
    assert h1["Content-Type"].startswith("text/plain")
    assert (u2, json.loads(b2)) == ("https://hooks.example/p", {"text": "PAGE: y"})


def test_ranked_title_and_criticality(inv):
    from vulnflow.clients import DTProject
    from vulnflow.ranking import Ranker, finding_title

    assert finding_title({"title": "T", "description": "D."}, "KEV name") == "KEV name"
    assert finding_title({"description": "First one. Second."}) == "First one"
    assert len(finding_title({"description": "x" * 300})) == 100
    p = DTProject("p", "host:web", "13", True, ["team-sysadm", "exposure-internet", "crit-critical"])
    f = {"component": {"name": "lib", "version": "1"}, "vulnerability": {"vulnId": "CVE-1"}}
    ranker = Ranker(inv.rules, {"CVE-1": {"vulnerabilityName": "Lib RCE"}}, record=[])
    ranker.rank(p, f, "sysadm")
    ranker.rank(p, f)  # no team: not recorded
    ranker.rank(p, f | {"analysis": {"isSuppressed": True}}, "sysadm")  # suppressed: not recorded
    assert ranker.record is not None and len(ranker.record) == 1
    r = ranker.record[0]
    assert (r.tier, r.criticality, r.title, r.kev) == (1, "critical", "Lib RCE", True)


def test_priority_sla_days_from_inventory(tmp_path):
    src = Path(INV).read_text()
    f = tmp_path / "inv.toml"
    old = "sla_days = { p1 = 7, p2 = 30, p3 = 90 }"
    assert old in src
    f.write_text(src.replace(old, "sla_days = { p1 = 3, p2 = 14 }", 1))
    assert load_inventory(f).rules.sla_days == {"p1": 3, "p2": 14}
    assert load_inventory(INV).rules.sla_days == {"p1": 7, "p2": 30, "p3": 90}


def test_ranking_reads_machines_toml_before_the_tags(inv, tmp_path):
    """An edit to machines.toml ranks at once, before `context --apply` updates the tags."""
    from vulnflow.clients import DTProject
    from vulnflow.ranking import rank_finding

    mf = tmp_path / "m.toml"
    mf.write_text('[hosts.web]\nteam = "sysadm"\nexposure = "internal"\n')
    m = load_machines(mf, inv.teams)
    stale = DTProject("h", "host:web", "13", True, ["team-sysadm", "exposure-internet"])
    f = {"component": {"name": "acl"}, "vulnerability": {"vulnId": "C", "cvssV3BaseScore": 8.0}}
    assert rank_finding(stale, f, inv.rules, set(), None)[0].reasons[-1] == "internet"  # tags
    v = rank_finding(stale, f, inv.rules, set(), None, m)[0]
    assert v.tier == 3 and v.reasons[-1] == "internal"  # machines.toml wins
    other = DTProject("o", "somethingelse", "1", True, ["team-dev", "exposure-internet"])
    assert rank_finding(other, f, inv.rules, set(), None, m)[0].reasons[-1] == "internet"  # fallback


def _rows(block: Any) -> list[list[str]]:
    return block.rows


def _text(block: Any) -> str:
    return block.text


RSS2 = b"""<?xml version="1.0"?><rss version="2.0"><channel><title>PSIRT</title>
<item><title>FortiOS heap overflow (CVE-2026-1001)</title><link>https://psirt.example/1</link>
<guid>fg-1</guid>
<description>&lt;p&gt;A &lt;b&gt;critical&lt;/b&gt; bug in FortiOS.&lt;/p&gt;</description>
<pubDate>Mon, 23 Nov 2026 10:00:00 +0000</pubDate></item>
<item><title>Unrelated gadget news</title><link>https://psirt.example/2</link></item>
</channel></rss>"""
ATOM_FEED = b"""<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>CERT</title>
<entry><id>urn:cert:7</id><title>OpenSSL advisory</title>
<link rel="alternate" href="https://cert.example/7"/>
<summary>Fixes CVE-2026-2002 and GHSA-xxxx-yyyy-zzzz is not one;
see GHSA-2222-3333-4444.</summary>
<updated>2026-11-24T08:00:00Z</updated></entry></feed>"""
RSS1_FEED = b"""<?xml version="1.0"?><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
xmlns="http://purl.org/rss/1.0/" xmlns:dc="http://purl.org/dc/elements/1.1/">
<item rdf:about="https://exploit.example/9"><title>PoC for CVE-2026-1001</title>
<link>https://exploit.example/9</link><description>exploit code</description>
<dc:date>2026-11-25T09:00:00Z</dc:date></item>
</rdf:RDF>"""
JSON_FEED = json.dumps(
    {
        "version": "https://jsonfeed.org/version/1.1",
        "items": [
            {
                "id": "n1",
                "url": "https://news.example/a",
                "title": "Attackers exploit FortiOS",
                "content_text": "Mass exploitation of CVE-2026-1001",
                "date_published": "2026-11-25T12:00:00Z",
            },
            {"id": "n2", "url": "https://news.example/b", "title": "Paperless-ngx 3.6 released"},
        ],
    }
).encode()
NEWS_TOML = """
[news.feeds.fortinet]
url = "https://psirt.example/rss"
teams = ["network"]
[news.feeds.cert]
url = "https://cert.example/atom"
kind = "cert"
[news.feeds.exploits]
url = "https://exploit.example/rdf"
kind = "exploit"
[news.feeds.news]
url = "https://news.example/feed.json"
kind = "news"
[news.feeds.off]
url = "https://off.example/rss"
enabled = false
[news.teams.network]
to = "net@example.org"
keywords = ["paperless-ngx"]
"""


def _news_routes() -> dict[str, object]:
    return {
        "GET psirt.example/rss": lambda m, u, h, b: Response(200, RSS2, {}),
        "GET cert.example/atom": lambda m, u, h, b: Response(200, ATOM_FEED, {}),
        "GET exploit.example/rdf": lambda m, u, h, b: Response(200, RSS1_FEED, {}),
        "GET news.example/feed.json": lambda m, u, h, b: Response(200, JSON_FEED, {}),
    }


def test_news_parses_feeds_and_only_downloads_them_whole(inv, tmp_path):
    from vulnflow import news

    mf = tmp_path / "m.toml"
    mf.write_text(NEWS_TOML)
    m = load_machines(mf, inv.teams)
    t = FakeTransport(_news_routes())
    items, errors = news.fetch_feeds(m.news_feeds.values(), transport=t)
    assert not errors
    # one GET per enabled feed, nothing else (no per-keyword or per-CVE queries)
    assert sorted(c[1] for c in t.calls) == sorted(f.url for f in m.news_feeds.values() if f.enabled)
    by = {i.key: i for i in items}
    rss = by["fortinet:fg-1"]
    assert rss.title == "FortiOS heap overflow (CVE-2026-1001)" and rss.ids == {"CVE-2026-1001"}
    assert rss.summary == "A critical bug in FortiOS." and rss.published == "2026-11-23T10:00:00+00:00"
    atom = by["cert:urn:cert:7"]
    assert atom.link == "https://cert.example/7" and atom.ids == {"CVE-2026-2002", "GHSA-2222-3333-4444"}
    assert by["exploits:https://exploit.example/9"].kind == "exploit"
    assert by["news:n1"].published == "2026-11-25T12:00:00+00:00"
    assert "news:n2" in by and "fortinet:https://psirt.example/2" in by
    # a broken feed is reported, the others still count
    bad = FakeTransport(
        {"GET psirt.example/rss": lambda m_, u, h, b: Response(200, b"<rss><channel>", {})}
    )
    items2, errors2 = news.fetch_feeds([m.news_feeds["fortinet"]], transport=bad)
    assert not items2 and errors2[0].startswith("feed fortinet:")


def test_news_matching_ranking_and_merge(inv, tmp_path):
    from vulnflow import news

    mf = tmp_path / "m.toml"
    mf.write_text(NEWS_TOML + '[subscriptions.sysadm.products]\nopenssl = ["openssl"]\n')
    m = load_machines(mf, inv.teams)
    add_subscriptions(inv, m)
    items, _ = news.fetch_feeds(m.news_feeds.values(), transport=FakeTransport(_news_routes()))
    findings = [
        ("network", "host:fw1@1", "fortios", "CVE-2026-1001"),
        ("dev", "code:app@2", "paperless-ngx", "CVE-2026-9"),
    ]
    alerts = [
        {"team": "sysadm", "cve": "CVE-2026-2002", "notify": "new"},
        {"team": "dev", "cve": "CVE-2026-1", "notify": ""},
    ]
    prof = news.build_profiles(inv, m, findings, alerts)
    net = prof["network"]
    assert net.keywords["fortios"] == "fortinet fortios (subscription)"
    assert net.keywords["paperless-ngx"] == "keyword 'paperless-ngx'"
    assert "gateway" not in net.keywords and "fortinet" in net.keywords  # STOP word, vendor
    assert net.open_ids == {"CVE-2026-1001": {"host:fw1@1"}}
    assert prof["sysadm"].alert_ids == {"CVE-2026-2002"} and not prof["dev"].alert_ids  # log-only
    assert "paperless-ngx" in prof["dev"].own_keywords

    ms = news.team_matches(items, net, m.news_feeds, {"CVE-2026-1001"})
    # the PSIRT item, the PoC and the news item share CVE-2026-1001: one entry, three links
    first = ms[0]
    assert first.own and first.exploited
    assert sorted(src for src, _ in first.links) == ["exploits", "fortinet", "news"]
    assert "CVE-2026-1001 open on 1 of your project" in first.why[0]
    assert "in CISA KEV: CVE-2026-1001" in first.why and "public exploit or PoC" in first.why
    titles = [x.item.title for x in ms]
    assert "Unrelated gadget news" in titles  # the network team's own feed: whole
    assert "Paperless-ngx 3.6 released" in titles  # its extra keyword
    assert "OpenSSL advisory" not in titles  # neither its CVE nor its keyword
    # ranking: own systems first, then exploited, then newest
    assert [x.urgent for x in ms] == sorted((x.urgent for x in ms), reverse=True)
    sysadm = [x.item.title for x in news.team_matches(items, prof["sysadm"], m.news_feeds, set())]
    assert sysadm == ["OpenSSL advisory"]  # alerted CVE and its openssl subscription
    assert "Unrelated gadget news" not in sysadm  # the network team's feed only goes there


def test_news_weekly_daily_seen_and_alert(inv, tmp_path):
    from datetime import UTC, datetime

    from vulnflow import news

    mf = tmp_path / "m.toml"
    mf.write_text(NEWS_TOML)
    m = load_machines(mf, inv.teams)
    items, _ = news.fetch_feeds(m.news_feeds.values(), transport=FakeTransport(_news_routes()))
    findings = [("network", "host:fw1@1", "fortios", "CVE-2026-1001")]
    alerts = [
        {
            "team": "network",
            "cve": "CVE-2026-1001",
            "notify": "kev",
            "tier": 1,
            "tier_name": "P1 Act",
            "received_at": "2026-11-25T10:00:00+00:00",
            "title": "FortiOS heap overflow",
        }
    ]
    kev_log = [
        {
            "seen_at": "2026-11-25T11:00:00+00:00",
            "cve": "CVE-2026-1001",
            "vendor": "Fortinet",
            "product": "FortiOS",
            "name": "FortiOS Heap Overflow",
            "findings": {"network": ["x"]},
            "follows": [],
        }
    ]
    ledger = [
        {
            "op": "ignore",
            "team": "network",
            "project_uuid": "p",
            "component_uuid": "c",
            "vuln_uuid": "v",
            "vuln_id": "CVE-2025-5",
            "component": "fortios",
            "project": "host:fw1",
            "comment": "accepted; review by 2026-12-01; reviewed 2026-09-01 via vulnflow",
        }
    ]
    prof = news.build_profiles(inv, m, findings, alerts)
    now = datetime(2026, 11, 26, 7, tzinfo=UTC)
    kev = {"CVE-2026-1001"}
    weekly = news.newsletter(
        "weekly",
        inv,
        m,
        prof,
        items,
        kev,
        {},
        alerts=alerts,
        kev_log=kev_log,
        ledger=ledger,
        teams=["network"],
        now=now,
    )
    (letter,) = weekly
    vf, newsec = letter.sections
    text = "\n".join(str(b) for b in vf.blocks)
    assert "P1 Act" in text and "FortiOS Heap Overflow" in text and "2026-12-01" in text
    assert newsec.title == "News for your team" and len(_rows(newsec.blocks[0])) == 3
    # daily: only urgent; after it was sent, the same items aren't sent again
    daily = news.newsletter("daily", inv, m, prof, items, kev, {}, teams=["network"], now=now)
    (d,) = daily
    assert (
        len(_rows(d.sections[0].blocks[0])) == 1
        and "**your systems**" in _rows(d.sections[0].blocks[0])[0][0]
    )
    seen = {"daily": {k: now.isoformat() for k in d.sent_keys}}
    assert news.newsletter("daily", inv, m, prof, items, kev, seen, teams=["network"], now=now) == []
    # alert by CVE: the team with the finding; and KEV followers for the vendor
    kev_index = {
        "CVE-2026-1001": {
            "cveID": "CVE-2026-1001",
            "dateAdded": "2026-11-25",
            "vendorProject": "Fortinet",
            "product": "FortiOS",
            "vulnerabilityName": "FortiOS Heap Overflow",
        }
    }
    letters = news.alert(
        "cve-2026-1001",
        inv,
        m,
        prof,
        items,
        kev_index,
        findings,
        followers=lambda v: ["network"] if v == "Fortinet" else [],
    )
    assert [x.team for x in letters] == ["network"]
    intro = letters[0].sections[0].blocks
    assert "fortios in host:fw1@1" in _text(intro[0]) and "**In CISA KEV** since 2026-11-25" in _text(
        intro[1]
    )
    assert len(_rows(letters[0].sections[1].blocks[0])) == 1  # the three feed items merged
    # alert by keyword, and --team for a team that isn't concerned
    kw = news.alert("paperless-ngx", inv, m, prof, items, {}, findings)
    assert [x.team for x in kw] == ["network"]
    forced = news.alert("CVE-2026-1001", inv, m, prof, items, {}, findings, teams=["dev"])
    assert "not found in your data" in _text(forced[0].sections[0].blocks[0])


def test_news_config_errors(inv, tmp_path):
    mf = tmp_path / "m.toml"
    for bad, msg in (
        ('[news.feeds.x]\nurl = "ftp://x"\n', "url must be http"),
        ('[news.feeds.x]\nurl = "https://x"\nkind = "blog"\n', "kind must be one of"),
        ('[news.feeds.x]\nurl = "https://x"\nteams = ["nope"]\n', "teams"),
        ('[news.teams.dev]\nto = "dev"\n', "e-mail address"),
        ('[news.teams.nope]\nto = "a@b"\n', "team 'nope'"),
        ("[news.other]\nx = 1\n", "unknown keys"),
    ):
        mf.write_text(bad)
        with pytest.raises(SystemExit, match=msg):
            load_machines(mf, inv.teams)


def test_newsletter_cli_mails_per_team_and_dry_run(inv, tmp_path, monkeypatch, capsys):
    from email import message_from_bytes

    from vulnflow.__main__ import main

    mf = tmp_path / "m.toml"
    mf.write_text(NEWS_TOML)
    monkeypatch.setattr("vulnflow.net.urllib_transport", FakeTransport(_news_routes()))
    for k, v in {
        "DT_API_KEY": "",
        "VULNFLOW_ENRICH_KEV": "0",
        "VULNFLOW_REPORT_TO": "all@example.org",
    }.items():
        monkeypatch.setenv(k, v)
    env_file = tmp_path / ".env"
    env_file.write_text("")
    base = [
        "--env-file",
        str(env_file),
        "--inventory",
        str(INV),
        "--data-dir",
        str(tmp_path),
        "--machines",
        str(mf),
    ]
    # dry run prints and records nothing
    assert main([*base, "newsletter", "weekly", "--dry-run"]) == 0
    assert "vulnflow weekly newsletter for Network" in capsys.readouterr().out
    assert not (tmp_path / "news-seen.json").exists()
    mails = tmp_path / "mail"
    assert main([*base, "newsletter", "weekly", "--mail-dir", str(mails)]) == 0
    got = {}
    for f in sorted(mails.glob("*.eml")):
        msg = message_from_bytes(f.read_bytes())
        got[msg["To"]] = msg["Subject"]
    assert got["net@example.org"].startswith("vulnflow weekly newsletter for Network (")
    # the other teams (no address) share one mail to VULNFLOW_REPORT_TO, if they have news
    assert set(got) <= {"net@example.org", "all@example.org"}
    assert (tmp_path / "news-seen.json").exists()
    assert main([*base, "newsletter", "alert"]) == 2  # alert needs an id


def test_set_tags_304_is_checked_by_reading_back():
    t = FakeTransport(
        {
            "PATCH /api/v1/project/p1": Response(304, b"", {}),
            "GET /api/v1/project/p1": {"uuid": "p1", "tags": [{"name": "b"}, {"name": "a"}]},
        }
    )
    dt = DependencyTrack("http://dt", "k", transport=t)
    dt.set_tags("p1", ["a", "b"])  # 304, and the tags are there: fine
    with pytest.raises(Exception, match="PATCH"):
        dt.set_tags("p1", ["a", "c"])


def test_agent_keys_per_host_team_keep_rotate_revoke():
    from vulnflow.bootstrap import DT_AGENT_PERMISSIONS, agent_key, dt_admin_http, revoke_agent

    dt = FakeDT(password=TEST_PW, force_change=False)
    admin = dt_admin_http("http://dt:8180", TEST_PW, transport=dt)
    k1, new1 = agent_key(admin, "web1")
    assert new1 and dt.keys[k1] == "agent-web1"
    assert {p["name"] for p in dt.teams["agent-web1"]["permissions"]} == set(DT_AGENT_PERMISSIONS)
    assert agent_key(admin, "web1", k1) == (k1, False)  # a working key is kept
    k2, new2 = agent_key(admin, "web1", k1, rotate=True)
    assert new2 and k2 != k1 and k1 not in dt.keys  # the old team and its keys are gone
    assert ("DELETE", "api/v1/team") in dt.calls
    k3, _ = agent_key(admin, "db1", k2)  # another host's key is not reused
    assert k3 != k2 and dt.keys[k3] == "agent-db1"
    assert revoke_agent(admin, "web1") and "agent-web1" not in dt.teams and k2 not in dt.keys
    assert not revoke_agent(admin, "web1")
    with pytest.raises(Exception, match="log in"):
        dt_admin_http("http://dt:8180", "wrong", transport=dt)


def test_ci_keys_per_pipeline_team_keep_rotate_revoke():
    from vulnflow.bootstrap import (
        DT_AGENT_PERMISSIONS,
        BootstrapError,
        agent_key,
        ci_key,
        dt_admin_http,
        revoke_ci,
    )

    dt = FakeDT(password=TEST_PW, force_change=False)
    admin = dt_admin_http("http://dt:8180", TEST_PW, transport=dt)
    k1, new1 = ci_key(admin, "myapp")
    assert new1 and dt.keys[k1] == "ci-myapp"
    assert {p["name"] for p in dt.teams["ci-myapp"]["permissions"]} == set(DT_AGENT_PERMISSIONS)
    assert ci_key(admin, "myapp", k1) == (k1, False)  # a working key is kept
    k2, new2 = ci_key(admin, "myapp", k1, rotate=True)
    assert new2 and k2 != k1 and k1 not in dt.keys
    agent, _ = agent_key(admin, "myapp")  # a host's key never counts as the pipeline's
    k3, new3 = ci_key(admin, "myapp", agent)
    assert new3 and dt.keys[k3] == "ci-myapp" and dt.keys[agent] == "agent-myapp"
    with pytest.raises(BootstrapError, match="CI name"):
        ci_key(admin, "../x")
    assert revoke_ci(admin, "myapp") and "ci-myapp" not in dt.teams and k3 not in dt.keys
    assert "agent-myapp" in dt.teams  # the host's team is left alone
    assert not revoke_ci(admin, "myapp")


def test_ci_key_cli_writes_a_private_key_file(tmp_path, monkeypatch, capsys):
    from vulnflow.__main__ import main

    dt = FakeDT(password=TEST_PW, force_change=False)
    monkeypatch.setattr("vulnflow.net.urllib_transport", dt)
    monkeypatch.setenv("DT_URL", "http://dt:8180")
    monkeypatch.setenv("DT_ADMIN_PASSWORD", TEST_PW)
    monkeypatch.setenv("VULNFLOW_AGENT_DT_URL", "https://vf.example.ts.net:8180")
    env_file = tmp_path / ".env"
    env_file.write_text("")
    out = tmp_path / "ci"
    args = ["--env-file", str(env_file), "ci-key", "myapp", "--out", str(out)]
    assert main(args) == 0
    f = out / "myapp" / "key"
    key = f.read_text().strip()
    assert dt.keys[key] == "ci-myapp"
    assert f.stat().st_mode & 0o777 == 0o600 and f.parent.stat().st_mode & 0o777 == 0o700
    text = capsys.readouterr().out
    assert key not in text and "DT_URL = https://vf.example.ts.net:8180" in text
    assert main(args) == 0 and f.read_text().strip() == key  # rerun keeps the key
    assert main(["--env-file", str(env_file), "ci-revoke", "myapp"]) == 0
    assert "ci-myapp" not in dt.teams


def test_maintenance_key_has_its_own_team_with_only_prune_permissions():
    from vulnflow.bootstrap import (
        DT_MAINTENANCE_PERMISSIONS,
        DT_MAINTENANCE_TEAM,
        dt_admin_http,
        maintenance_key,
    )

    dt = FakeDT(password=TEST_PW, force_change=False)
    admin = dt_admin_http("http://dt:8180", TEST_PW, transport=dt)
    k1, new1 = maintenance_key(admin)
    assert new1 and dt.keys[k1] == DT_MAINTENANCE_TEAM == "vulnflow-maintenance"
    assert (
        {p["name"] for p in dt.teams[DT_MAINTENANCE_TEAM]["permissions"]}
        == {
            "VIEW_PORTFOLIO",
            "VIEW_VULNERABILITY",
            "VULNERABILITY_ANALYSIS",
            "PORTFOLIO_MANAGEMENT",
        }
        == set(DT_MAINTENANCE_PERMISSIONS)
    )
    assert maintenance_key(admin, k1) == (k1, False)  # rerun of dt-bootstrap keeps it


def test_web_key_is_read_only():
    from vulnflow.bootstrap import DT_WEB_TEAM, dt_admin_http, web_key

    dt = FakeDT(password=TEST_PW, force_change=False)
    admin = dt_admin_http("http://dt:8180", TEST_PW, transport=dt)
    k, new = web_key(admin)
    assert new and dt.keys[k] == DT_WEB_TEAM == "vulnflow-web"
    # the start page's dry runs only read; nothing that writes or uploads
    assert {p["name"] for p in dt.teams[DT_WEB_TEAM]["permissions"]} == {
        "VIEW_PORTFOLIO",
        "VIEW_VULNERABILITY",
    }
    assert web_key(admin, k) == (k, False)


def test_write_bundle_is_private(tmp_path):
    from vulnflow.machines import read_bundle_key, write_bundle

    d = write_bundle(tmp_path / "agents", "web1", {"host": "web1"}, "odt_k")
    assert json.loads((d / "config.json").read_text()) == {"host": "web1"}
    assert read_bundle_key(tmp_path / "agents", "web1") == "odt_k"
    assert read_bundle_key(tmp_path / "agents", "other") == ""
    assert (d.stat().st_mode & 0o777, (d / "key").stat().st_mode & 0o777) == (0o700, 0o600)
    assert (d / "config.json").stat().st_mode & 0o077 == 0


def test_last_pushes_and_stale_report(tmp_path, capsys):
    from vulnflow.machines import last_pushes, report

    _, m = load_estate(tmp_path)
    now = 1_800_000_000.0
    hosts = [
        {
            "uuid": "1",
            "name": "host:web1",
            "version": "debian-12",
            "lastBomImport": (now - 9 * 86400) * 1000,
        },
        {"uuid": "2", "name": "host:web1", "version": "debian-13", "lastBomImport": (now - 3600) * 1000},
        {
            "uuid": "3",
            "name": "host:db1",
            "version": "pinned-1",
            "lastBomImport": "2020-01-01T00:00:00Z",
        },
    ]
    t = FakeTransport(
        {"GET /api/v1/project/tag/kind-host": hosts, "GET /api/v1/project/tag/kind-laptop": []}
    )
    pushes = last_pushes(DependencyTrack("http://dt:8180", "odt_key", transport=t))
    assert pushes["host:web1"] == pytest.approx(now - 3600)  # newest version wins
    assert report(m, pushes, stale_days=2, now=now) == 3  # db1 old, mbp and lone never
    out = capsys.readouterr().out
    assert "[servers]" in out and "[no group]" in out
    assert "web1" in out and "ok last push 0.0 days ago" in out
    assert "STALE never pushed" in out
    assert report(m, None, stale_days=2) == 0  # DT not asked: list only


def test_agent_reports_itself_and_machines_shows_old_agents(tmp_path, capsys):
    from vulnflow.machines import AGENT, agent_hash, agent_notes, report

    a = load_agent()
    comp = a.agent_component()
    # the agent and the server hash the same file the same way
    assert comp == {"type": "data", "bom-ref": AGENT, "name": AGENT, "version": agent_hash()}
    assert re.fullmatch(r"[0-9a-f]{12}", agent_hash())
    assert a.agent_component(tmp_path / "gone") is None and agent_hash(tmp_path / "gone") == ""
    a.HOST_SCANS["fake"] = lambda cfg: a.parse_docs(syft_doc(("curl", "8")))
    r = a.collect_host(
        {"host_project": {"name": "host:x", "version": "1", "scans": ["fake"], "tags": []}}
    )
    assert [c for c in r.sbom["components"] if c["name"] == AGENT] == [comp]

    _, m = load_estate(tmp_path)
    now = 1_800_000_000.0

    def project(uuid, name, version, age):
        return {"uuid": uuid, "name": name, "version": version, "lastBomImport": (now - age) * 1000}

    hosts = [
        project("old", "host:web1", "debian-12", 900),
        project("new", "host:web1", "debian-13", 60),  # only the newest version is asked
        project("db", "host:db1", "1", 60),
    ]

    def check(web, db):
        def named(uuid):
            return f"GET /api/v1/component/identity?name={AGENT}&project={uuid}&"

        t = FakeTransport(
            {
                "GET /api/v1/project/tag/kind-host": hosts,
                "GET /api/v1/project/tag/kind-laptop": [],
                named("new"): web,
                named("db"): db,
            }
        )
        dt = DependencyTrack("http://dt:8180", "odt_key", transport=t)
        return agent_notes(dt, m, agent_hash())

    current = {"name": AGENT, "version": agent_hash()}
    assert check([current], [current]) == {}  # nothing to say
    notes = check([{"name": AGENT, "version": "0" * 12}], [{"name": f"{AGENT}-x", "version": "1"}])
    assert notes["host:web1"].startswith("agent outdated")
    assert notes["host:db1"].startswith("agent unknown")  # DT matches a substring
    pushes = {"host:web1": now - 60, "host:db1": now - 60}
    stale = report(m, pushes, stale_days=2, now=now)
    capsys.readouterr()
    assert report(m, pushes, stale_days=2, now=now, agents=notes) == stale  # not a stale host
    out = capsys.readouterr().out
    assert "ok last push 0.0 days ago; agent outdated (reinstall)" in out


def test_agent_merge_keeps_every_file_location():
    a = load_agent()

    def stdlib(*paths):
        props = [{"name": "syft:package:foundBy", "value": "go-module-binary-cataloger"}]
        for i, p in enumerate(paths):
            props += [
                {"name": f"syft:location:{i}:path", "value": p},
                {"name": f"syft:location:{i}:layerID", "value": f"sha256:{i}"},
            ]
        return {"type": "library", "name": "stdlib", "version": "go1.24.4", "properties": props}

    docs = [
        {"specVersion": "1.6", "components": [stdlib("/usr/bin/podman")]},
        {"specVersion": "1.6", "components": [stdlib("/usr/bin/buildah", "/usr/bin/podman")]},
        {"specVersion": "1.6", "components": [stdlib("/usr/bin/skopeo")]},
    ]
    (c,) = a.merge_boms(docs)["components"]
    locs = {p["name"]: p["value"] for p in c["properties"] if p["name"].startswith("syft:location:")}
    assert locs == {
        "syft:location:0:path": "/usr/bin/podman",
        "syft:location:0:layerID": "sha256:0",
        "syft:location:1:path": "/usr/bin/buildah",  # renumbered after the kept one
        "syft:location:1:layerID": "sha256:0",
        "syft:location:2:path": "/usr/bin/skopeo",  # podman again was not repeated
        "syft:location:2:layerID": "sha256:0",
    }
    assert len(docs[0]["components"][0]["properties"]) == 3  # the input was not changed

    many = [{"specVersion": "1.6", "components": [stdlib(f"/bin/b{i}")]} for i in range(40)]
    (c,) = a.merge_boms(many)["components"]
    paths = [p for p in c["properties"] if p["name"].endswith(":path")]
    assert len(paths) == a.MAX_LOCATIONS


def test_agent_merge_brew_apps_and_images():
    a = load_agent()
    raw = (
        syft_doc(("curl", "8"), ("bash", "5")) + "\n" + syft_doc(("curl", "8"), ("git", "2"), spec="1.5")
    )
    docs = a.parse_docs(raw)
    merged = a.merge_boms(docs)
    assert merged["specVersion"] == "1.6"
    assert [c["name"] for c in merged["components"]] == ["curl", "bash", "git"]
    assert len({c["bom-ref"] for c in merged["components"]}) == 3
    with pytest.raises(a.ScanError):
        a.parse_docs("{} not json")

    info = {
        "formulae": [
            {"name": "python@3.12", "installed": [{"version": "3.12.7_1"}]},
            {"name": "ripgrep", "installed": [{"version": "14.1.1"}]},
            {"name": "curl", "installed": [{"version": "8.10.1"}]},
            {"name": "orphan", "installed": []},
        ],
        "casks": [{"token": "firefox", "installed": "131.0", "version": "132.0"}, {"token": "nover"}],
    }
    comps = a.brew_bom(info, {"ripgrep": "burntsushi:ripgrep"})["components"]
    status = [c for c in comps if c["type"] == "data"]
    by = {(c["name"], c["version"]): c for c in comps if c["type"] != "data"}
    assert [c["name"] for c in status] == ["vulnflow-client-status"]  # nothing marked outdated
    assert status[0]["properties"] == [{"name": "vulnflow:client:brew-outdated", "value": "0"}]
    assert set(by) == {
        ("python@3.12", "3.12.7"),
        ("ripgrep", "14.1.1"),
        ("curl", "8.10.1"),
        ("firefox", "131.0"),
    }
    assert by[("python@3.12", "3.12.7")]["cpe"] == "cpe:2.3:a:python:python:3.12.7:*:*:*:*:*:*:*"
    assert by[("python@3.12", "3.12.7")]["purl"] == "pkg:generic/python%403.12@3.12.7"
    assert by[("ripgrep", "14.1.1")]["cpe"].startswith("cpe:2.3:a:burntsushi:ripgrep:14.1.1:")
    assert by[("curl", "8.10.1")]["cpe"].startswith("cpe:2.3:a:haxx:curl:")

    app = a.app_entry(
        {
            "CFBundleIdentifier": "com.google.Chrome",
            "CFBundleName": "Google Chrome",
            "CFBundleShortVersionString": "130.0.1",
        },
        {},
    )
    assert app["purl"] == "pkg:generic/com.google.Chrome@130.0.1"
    assert app["cpe"].startswith("cpe:2.3:a:google:chrome:130.0.1:")
    assert a.app_entry({"CFBundleIdentifier": "com.x.y", "CFBundleName": "Y"}, {}) is None
    docker = a.app_entry(
        {
            "CFBundleIdentifier": "com.docker.docker",
            "CFBundleName": "Docker",
            "CFBundleShortVersionString": "4.100.0",
        },
        {},
    )
    assert docker["cpe"].startswith("cpe:2.3:a:docker:desktop:4.100.0:")  # not docker:docker (Engine)

    assert a.split_image("ghcr.io/o/app:1.2") == ("ghcr.io/o/app", "1.2")
    assert a.split_image("localhost:5000/app") == ("localhost:5000/app", "latest")
    assert a.split_image("nginx@sha256:" + "a" * 64) == ("nginx", "sha256aaaaaaaaaaaa")


class FakeTools:
    """Stands in for the agent's run(): answers by tool and argument, records argv."""

    def __init__(self, answers: dict[str, tuple[int, str, str]]):
        self.answers = answers
        self.calls: list[list[str]] = []
        self.envs: list[dict[str, str] | None] = []

    def __call__(self, argv, timeout=1800, **kw):
        self.calls.append(list(argv))
        self.envs.append(kw.get("env"))
        tool = Path(argv[0]).name
        key = tool
        if tool == "syft":
            key = f"syft {argv[2]}"
        elif tool in ("docker", "podman"):
            key = f"{tool} {argv[1]}" + (f" as {kw['user']}" if "user" in kw else "")
        if key not in self.answers:
            raise AssertionError(f"unexpected command {argv}")
        return self.answers[key]


class FakeResponse:
    def __init__(self, body: bytes):
        self.body = body

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def read(self) -> bytes:
        return self.body


class FakeUrlopen:
    def __init__(self):
        self.requests: list[Any] = []

    def __call__(self, req, timeout=None):
        self.requests.append(req)
        return FakeResponse(b'{"token": "tok-1"}')


def test_go_cargo_pypi_lose_their_cpe_before_upload():
    """#196: NVD matches syft's CPE on Go modules, Rust crates and Python packages by name
    (google:protobuf = protobuf's C++ code, tokio:tokio = mio's CVEs, the http-body crate =
    Perl's HTTP::Body); OSV matches them by purl, which stays."""
    import base64

    from vulnflow.clients import NO_CPE_PURLS, drop_pkg_cpes

    go = {
        "type": "library", "name": "google.golang.org/protobuf", "version": "v1.36.12",
        "purl": "pkg:golang/google.golang.org/protobuf@v1.36.12",
        "cpe": "cpe:2.3:a:google:protobuf:v1.36.12:*:*:*:*:*:*:*",
        "properties": [
            {"name": "syft:cpe23", "value": "cpe:2.3:a:golang:protobuf:v1.36.12:*:*:*:*:*:*:*"},
            {"name": "syft:location:0:path", "value": "/usr/bin/x"},
        ],
    }  # fmt: skip
    deb = {
        "name": "openssl",
        "version": "3",
        "purl": "pkg:deb/debian/openssl@3",
        "cpe": "cpe:2.3:a:openssl:openssl:3:*:*:*:*:*:*:*",
    }
    crate = {
        "name": "tokio", "version": "1.54.1", "purl": "pkg:cargo/tokio@1.54.1",
        "cpe": "cpe:2.3:a:tokio:tokio:1.54.1:*:*:*:*:rust:*:*",
        "properties": [{"name": "syft:cpe23", "value": "cpe:2.3:a:tokio:tokio:1.54.1:*:*:*:*:*:*:*"}],
    }  # fmt: skip
    py = {
        "name": "marshmallow", "version": "3.26.2", "purl": "pkg:pypi/marshmallow@3.26.2",
        "cpe": "cpe:2.3:a:marshmallow_project:marshmallow:3.26.2:*:*:*:*:python:*:*",
    }  # fmt: skip
    nested = {"name": "app", "purl": "pkg:generic/app@1", "components": [dict(go)]}

    # the agent
    a = load_agent()
    assert a.NO_CPE_PURLS == NO_CPE_PURLS  # the two stay in step
    merged = a.merge_boms([{"components": [go, deb, crate, py]}])["components"]
    assert "cpe" not in merged[0] and merged[0]["purl"] == go["purl"]
    assert merged[0]["properties"] == [{"name": "syft:location:0:path", "value": "/usr/bin/x"}]
    assert merged[1]["cpe"] == deb["cpe"]  # other ecosystems keep theirs
    assert "cpe" not in merged[2] and merged[2]["properties"] == []
    assert "cpe" not in merged[3] and merged[3]["purl"] == py["purl"]

    # vulnflow's own uploads
    raw = json.dumps({"bomFormat": "CycloneDX", "components": [go, deb, nested, crate, py]}).encode()
    out = json.loads(drop_pkg_cpes(raw))
    assert "cpe" not in out["components"][0] and out["components"][1]["cpe"] == deb["cpe"]
    assert "cpe" not in out["components"][2]["components"][0]  # nested too
    assert "cpe" not in out["components"][3] and out["components"][3]["properties"] == []
    assert "cpe" not in out["components"][4]
    untouched = json.dumps({"bomFormat": "CycloneDX", "components": [deb]}, indent=1).encode()
    assert drop_pkg_cpes(untouched) is untouched  # nothing to drop: byte for byte
    xml = b"<bom xmlns='http://cyclonedx.org/schema/bom/1.5'/>"
    assert drop_pkg_cpes(xml) is xml

    sent: list[dict] = []

    def put(m, url, h, b):
        sent.append(json.loads(b))
        return Response(200, b'{"token": "t"}', {})

    dt = DependencyTrack("http://dt", "k", transport=FakeTransport({"PUT /api/v1/bom": put}))
    assert dt.upload_bom("app", "1", raw, ["team-dev"]) == "t"
    uploaded = json.loads(base64.b64decode(sent[0]["bom"]))
    assert "cpe" not in uploaded["components"][0]


def test_agent_brew_keeps_the_revision_and_the_resolved_advisories(tmp_path):
    """#190: Homebrew's `_N` revision is often a backported fix; the installed formula in the
    Cellar says which (`resolves`), read locally."""
    a = load_agent()
    brew = tmp_path / "Cellar" / "libssh2" / "1.11.1_7" / ".brew"
    brew.mkdir(parents=True)
    (brew / "libssh2.rb").write_text(
        'class Libssh2 < Formula\n  revision 7\n  patch do\n    url "https://x/1.patch"\n'
        '    resolves "CVE-2026-66032"\n  end\n  patch do\n    resolves "OSV-2025-90", "OSV-2025-92"\n'
        '    resolves "not an id", "CVE-2026-66032"\n  end\nend\n'
    )
    info = {
        "formulae": [
            {"name": "libssh2", "installed": [{"version": "1.11.1_7"}]},
            {"name": "wget", "installed": [{"version": "1.25.0_2"}]},  # no formula copy: no list
            {"name": "jq", "installed": [{"version": "1.8.1"}]},  # no revision
        ]
    }
    comps = {c["name"]: c for c in a.brew_bom(info, {}, tmp_path / "Cellar")["components"]}
    props = {n: {p["name"]: p["value"] for p in c["properties"]} for n, c in comps.items()}
    assert comps["libssh2"]["version"] == "1.11.1"  # NVD matching unchanged
    assert props["libssh2"] == {
        "vulnflow:source": "homebrew",
        "vulnflow:homebrew:revision": "7",
        "vulnflow:homebrew:resolves": "CVE-2026-66032,OSV-2025-90,OSV-2025-92",
    }
    assert props["wget"] == {"vulnflow:source": "homebrew", "vulnflow:homebrew:revision": "2"}
    assert props["jq"] == {"vulnflow:source": "homebrew"}
    assert a.brew_resolves(None, "libssh2", "1.11.1_7") == []
    assert a.brew_resolves(tmp_path / "Cellar", "../x", "1") == []  # never outside the Cellar


def agent_files(tmp_path, cfg: dict) -> Path:
    d = tmp_path / "agent"
    d.mkdir()
    (d / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
    (d / "key").write_text("odt_agentkey\n", encoding="utf-8")
    (d / "key").chmod(0o600)
    return d / "config.json"


def test_agent_pushes_host_containers_and_code(tmp_path, monkeypatch, capsys):
    from vulnflow.machines import agent_config

    a = load_agent()
    inv, m = load_estate(tmp_path)
    cfg_file = agent_files(tmp_path, agent_config(m.hosts["web1"], m, inv, "https://vf.ts.net:8180"))
    good = syft_doc(("openssl", "3.0.15"))
    tools = FakeTools(
        {
            "syft dir:/": (0, syft_doc(("libc6", "2.41")), ""),
            "docker --version": (0, "Docker version 29.1.0, build 1234567\n", ""),
            "docker ps": (0, "c1\ta\tnginx:1.27\nc2\tb\tbroken:1\nc3\tc\tnginx:1.27\n", ""),
            "docker inspect": (1, "", "daemon too old"),  # no image IDs: the names are scanned
            "podman ps": (0, "c4\td\tdocker.io/library/redis:7.4\nc5\te\tnginx:1.27\n", ""),
            "podman inspect": (1, "", ""),
            "syft docker:nginx:1.27": (0, good, ""),
            "syft podman:nginx:1.27": (0, good, ""),
            "syft docker:broken:1": (1, "", "cannot pull"),
            "syft podman:docker.io/library/redis:7.4": (0, syft_doc(("redis", "7.4.2")), ""),
            "syft dir:/srv/myapp": (0, syft_doc(("django", "5.1")), ""),
            "git": (0, "v1.4.0\n", ""),
        }
    )
    monkeypatch.setattr(a, "run", tools)
    monkeypatch.setattr(a, "which", lambda tool: f"/usr/bin/{tool}")
    monkeypatch.setattr(a, "os_version", lambda: "debian-13")
    monkeypatch.setattr(a.sys, "platform", "linux")
    uname = os.uname_result(("Linux", "web1", "6.12.117+deb13-cloud-amd64", "#1", "x86_64"))
    monkeypatch.setattr(a.os, "uname", lambda: uname)
    opener = FakeUrlopen()
    monkeypatch.setattr(a.urllib.request, "urlopen", opener)

    assert a.main(["--config", str(cfg_file)]) == 1  # the broken image fails the run ...
    assert "FAIL  container:broken" in capsys.readouterr().out
    got = {}
    for req in opener.requests:
        assert (req.get_method(), req.full_url) == ("PUT", "https://vf.ts.net:8180/api/v1/bom")
        assert req.get_header("X-api-key") == "odt_agentkey"
        body = json.loads(req.data)
        assert body["autoCreate"] is True
        names = [c["name"] for c in json.loads(base64.b64decode(body["bom"]))["components"]]
        got[body["projectName"]] = (
            body["projectVersion"],
            [t["name"] for t in body["projectTags"]],
            names,
        )
    # ... but the host, the good image (scanned once) and the code were each uploaded to their owner
    assert got == {
        "host:web1": (
            "debian-13",
            ["team-sysadm", "kind-host", "group-servers"],
            # the running kernel isn't a package in this SBOM; the agent reports itself
            ["libc6", "linux_kernel", "vulnflow-agent"],
        ),
        "container:nginx": ("1.27+web1", ["team-dev", "kind-container", "host-web1"], ["openssl"]),
        "container:docker.io/library/redis": (
            "7.4+web1",
            ["team-dev", "kind-container", "host-web1"],
            ["redis"],
        ),
        "code:myapp": ("v1.4.0", ["team-dev", "kind-app", "host-web1"], ["django"]),
    }
    # nginx runs twice under docker (scanned once: the same image) and once under podman,
    # whose store has its own image: both are in the one project (audit 2026-12-08, #2)
    scans = [c[2] for c in tools.calls if c[0].endswith("syft") and c[2].endswith("nginx:1.27")]
    assert scans == ["docker:nginx:1.27", "podman:nginx:1.27"]
    calls = zip(tools.calls, tools.envs, strict=True)
    syft_env = [e for c, e in calls if c[0].endswith("syft")]
    assert syft_env and all(e and e["SYFT_FILE_METADATA_SELECTION"] == "none" for e in syft_env)
    system = next(c for c in tools.calls if c[:3] == ["/usr/bin/syft", "scan", "dir:/"])
    for x in ("./var/lib/containers/**", "./var/cache/**", "./root/.cache/**", "./usr/lib/modules/**"):
        assert x in system
    git = next(c for c in tools.calls if c[0].endswith("git"))
    assert git[1:] == ["-C", "/srv/myapp", "describe", "--tags", "--always"]  # no safe.directory


def _as_root(a, monkeypatch, tmp_path):
    """The agent as root, with PATH = a bin directory of ours (not root's) + /usr/bin."""
    own = tmp_path / "bin"
    own.mkdir()
    for tool in ("npm", "git", "syft"):
        (own / tool).write_text("#!/bin/sh\n")
        (own / tool).chmod(0o755)
    monkeypatch.setattr(a.os, "geteuid", lambda: 0)
    monkeypatch.setattr(a, "_all_path", lambda: f"{own}{os.pathsep}/usr/bin")
    return own


@pytest.mark.skipif(os.geteuid() == 0, reason="needs files not owned by root")
def test_agent_as_root_ignores_tools_root_cannot_trust(tmp_path, monkeypatch):
    a = load_agent()
    own = _as_root(a, monkeypatch, tmp_path)
    # as root only the OS's own directories, never PATH from the environment
    monkeypatch.setenv("PATH", f"{own}{os.pathsep}/usr/bin")
    assert set(a.search_path().split(os.pathsep)) <= set(a.ROOT_PATH)
    assert str(own) not in a.search_path()
    assert not (a.which("syft") or "").startswith(str(own))  # nor run as root
    # npm only needs to say where global modules are: it runs as the user who owns it
    exe, kw = a.user_tool("npm")
    assert exe == str(own / "npm")
    assert kw["user"] == os.getuid() and kw["env"]["HOME"] == pwd.getpwuid(os.getuid()).pw_dir
    # a root-owned tool under a directory others may write to is not run at all
    monkeypatch.setattr(a, "_untrusted_by", lambda path: 0)
    monkeypatch.setattr(a, "_root_safe", lambda path: False)
    with pytest.raises(a.ScanError):
        a.user_tool("npm")


@pytest.mark.skipif(os.geteuid() == 0, reason="needs files not owned by root")
def test_agent_as_root_runs_git_as_the_repository_owner(tmp_path, monkeypatch):
    a = load_agent()
    _as_root(a, monkeypatch, tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(a, "which", lambda tool: "/usr/bin/git")
    seen = []

    def run(argv, timeout=1800, **kw):
        seen.append((argv, kw))
        return 0, "v2.0.1\n", ""

    monkeypatch.setattr(a, "run", run)
    assert a.git_version(str(repo)) == "v2.0.1"
    argv, kw = seen[0]
    assert argv == ["/usr/bin/git", "-C", str(repo), "describe", "--tags", "--always"]
    assert kw["user"] == os.getuid()


@pytest.mark.skipif(os.geteuid() == 0, reason="needs files not owned by root")
def test_agent_untrusted_by_names_who_could_replace_the_tool(tmp_path):
    a = load_agent()
    assert a._untrusted_by("/bin/sh") is None  # root's own shell
    d = tmp_path / "d"
    d.mkdir()
    # a symlink to root's shell in a directory of ours: we could re-point it
    (d / "tool").symlink_to("/bin/sh")
    assert a._untrusted_by(str(d / "tool")) == os.getuid()
    (d / "tool2").write_text("")
    assert a._untrusted_by(str(d / "tool2")) == os.getuid()


def test_agent_reports_syft_errors(monkeypatch):
    a = load_agent()
    # real stderr of syft 1.57.2 without -q (with -q it is empty)
    err = (
        "[0001]  WARN \x1b[33mslow registry\x1b[0m\n"
        "[0003] ERROR \x1b[31mcould not determine source: unable to load image: "
        "write /var/tmp/x/layer.tar: no space left on device\x1b[0m\n"
    )
    tools = FakeTools({"syft docker:big:1": (1, "", err)})
    monkeypatch.setattr(a, "run", tools)
    monkeypatch.setattr(a, "which", lambda tool: f"/usr/bin/{tool}")
    with pytest.raises(a.ScanError) as exc:
        a.syft("docker:big:1")
    assert str(exc.value) == (
        "syft docker:big:1 failed (1): could not determine source: unable to load image: "
        "write /var/tmp/x/layer.tar: no space left on device"
    )
    assert "-q" not in tools.calls[0]

    assert a.syft_error("") == "no error output"
    assert a.syft_error("panic: boom\ngoroutine 1\n") == "goroutine 1"
    long = a.syft_error("[0001] ERROR " + "x" * 500 + " no space left on device")
    assert len(long) == 400 and long.startswith("…") and long.endswith("no space left on device")


def test_agent_drops_files_and_handles_podman(monkeypatch):
    a = load_agent()
    doc = json.loads(syft_doc(("libc6", "2.41")))
    doc["components"].append({"type": "file", "name": "/usr/bin/ls", "bom-ref": "f1"})
    assert [c["name"] for c in a.merge_boms([doc])["components"]] == ["libc6"]

    # podman-docker's `docker` is podman: list podman once, not a docker daemon that isn't there
    tools = FakeTools(
        {
            "docker --version": (0, "podman version 5.4.2\n", ""),
            "podman ps": (0, "c1\tapp\tquay.io/x/app:2\n", ""),
            "podman inspect": (125, "", "no such container"),  # no ID: the name is scanned
            "syft podman:quay.io/x/app:2": (1, "", "cannot connect to podman socket"),
        }
    )
    monkeypatch.setattr(a, "run", tools)
    monkeypatch.setattr(a, "which", lambda tool: f"/usr/bin/{tool}")
    results, errors = a.collect_containers({"host": "h1", "containers": {"tags": []}})
    assert results == []
    assert errors == [
        "container:quay.io/x/app: syft podman:quay.io/x/app:2 failed (1): cannot connect to "
        "podman socket; " + a.PODMAN_SOCKET_HINT
    ]
    assert not any(c[:2] == ["/usr/bin/docker", "ps"] for c in tools.calls)

    # one runtime that can't be listed is reported; the other is still scanned
    tools = FakeTools(
        {
            "podman ps": (125, "", "permission denied"),
            "docker --version": (0, "Docker version 29.1.0\n", ""),
            "docker ps": (0, "c2\tweb\tnginx:1.27\n", ""),
            "docker inspect": (0, f"c2{'0' * 62}\tsha256:{'1' * 64}\n", ""),
            f"syft docker:sha256:{'1' * 64}": (0, syft_doc(("openssl", "3.0.15")), ""),
        }
    )
    monkeypatch.setattr(a, "run", tools)
    results, errors = a.collect_containers({"host": "h1", "containers": {"tags": []}})
    assert [r.project for r in results] == ["container:nginx"]
    # the host in the version: the same image and tag on another host is another project
    assert [r.version for r in results] == ["1.27+h1"]
    assert errors == ["containers on h1: podman ps failed (125): permission denied"]

    monkeypatch.setattr(a, "which", lambda tool: None)
    with pytest.raises(a.ScanError, match="neither docker nor podman"):
        a.collect_containers({"host": "h1", "containers": {"tags": []}})


def test_agent_scans_the_image_a_container_runs_not_its_tag(monkeypatch):
    # golink pinned `ghcr.io/tailscale/golink:main@sha256:...`: `docker ps` says
    # `...golink:main`, and the local `main` tag still pointed at an older pull, so syft
    # scanned that image (2026-12-05). The container's own image ID is scanned instead;
    # project name and version still come from the name.
    a = load_agent()
    running, cid = "b7" * 32, "3f" * 32
    tools = FakeTools(
        {
            "docker --version": (0, "Docker version 29.1.0\n", ""),
            "docker ps": (0, f"{cid[:12]}\tgolink\tghcr.io/tailscale/golink:main\n", ""),
            "docker inspect": (0, f"{cid}\tsha256:{running}\n", ""),
            f"syft docker:sha256:{running}": (0, syft_doc(("golang.org/x/net", "v0.62.0")), ""),
        }
    )
    monkeypatch.setattr(a, "run", tools)
    monkeypatch.setattr(a, "which", lambda tool: None if tool == "podman" else f"/usr/bin/{tool}")
    results, errors = a.collect_containers({"host": "h1", "containers": {"tags": []}})
    assert errors == []
    assert [(r.project, r.version) for r in results] == [
        ("container:ghcr.io/tailscale/golink", "main+h1")
    ]
    inspect = next(c for c in tools.calls if c[1] == "inspect")
    assert inspect[-1] == cid[:12]
    assert not any(c[0].endswith("syft") and "golink:main" in c[2] for c in tools.calls)


def test_agent_skips_every_forgejo_runner_container():
    a = load_agent()
    h = "ab" * 32
    runner = [
        f"FORGEJO-ACTIONS-TASK-7_WORKFLOW-{h}_JOB-build",  # job
        f"FORGEJO-ACTIONS-TASK-7-WORKFLOW-{h}-JOB-megalinter_STEP-lint",  # docker action step
        "FORGEJO-ACTIONS-TASK-7-WORKFLOW-abababababababababababababababababababa-" + h,  # service
        "GITEA-ACTIONS-TASK-3_WORKFLOW-x",
        f"WORKFLOW-{h}_JOB-test",  # plain act, no prefix
    ]
    kept = ["searxng", "paperless-db-dumper", "my-WORKFLOW-app", f"x{h}", "forgejo-runner"]
    assert [n for n in runner if not a.RUNNER_JOB_RE.search(n)] == []
    assert [n for n in kept if a.RUNNER_JOB_RE.search(n)] == []


def test_agent_rootless_podman_and_runner_jobs(tmp_path, monkeypatch):
    a = load_agent()
    pw = pwd.struct_passwd(("alice", "x", 1000, 1000, "", "/home/alice", "/bin/bash"))
    job = "FORGEJO-ACTIONS-TASK-7_WORKFLOW-" + "ab" * 32 + "_JOB-build"
    saved: list[Path] = []

    class Tools(FakeTools):
        def __call__(self, argv, timeout=1800, **kw):
            if argv[1:3] == ["image", "save"]:
                assert "-o" not in argv  # podman can't see the unit's private /var/tmp
                kw["stdout_file"].write(b"oci")
                saved.append(Path(kw["stdout_file"].name))
            return super().__call__(argv, timeout, **kw)

    tools = Tools(
        {
            "docker --version": (0, "Docker version 29.1.0\n", ""),
            "docker ps": (0, f"j1\t{job}\tnode:22\nw1\tweb\tnginx:1.27\n", ""),
            "docker inspect": (0, f"w1{'0' * 62}\tsha256:{'a' * 64}\n", ""),
            "podman ps": (0, "", ""),
            "podman ps as 1000": (
                0,
                "g1\tgrafana\tdocker.io/grafana/grafana:12.3\nw2\tweb2\tnginx:1.27\n",
                "",
            ),
            "podman inspect as 1000": (0, f"g1{'0' * 62}\t{'b' * 64}\nw2{'0' * 62}\t{'c' * 64}\n", ""),
            "podman image as 1000": (0, "", ""),
            f"syft docker:sha256:{'a' * 64}": (0, syft_doc(("openssl", "3.0.15")), ""),
        }
    )
    monkeypatch.setattr(a, "run", tools)
    monkeypatch.setattr(a, "which", lambda tool: f"/usr/bin/{tool}")
    monkeypatch.setattr(a, "rootless_podman_users", lambda: [pw])
    monkeypatch.setattr(a.pwd, "getpwnam", lambda name: pw)
    monkeypatch.setattr(a, "ARCHIVE_DIR", str(tmp_path))
    real_syft = a.syft

    chowned: list[tuple[str, int]] = []
    monkeypatch.setattr(a.os, "chown", lambda path, uid, gid: chowned.append((str(path), uid)))

    def syft(target, extra=(), as_pw=None, files=None):
        if target.startswith("oci-archive:"):
            assert Path(target.split(":", 1)[1]).read_text(encoding="utf-8") == "oci"
            assert as_pw is pw  # root never parses a user's image itself
            return a.parse_docs(syft_doc(("grafana", "12.3.0")))
        assert as_pw is None
        return real_syft(target, extra, files=files)

    monkeypatch.setattr(a, "syft", syft)
    results, errors = a.collect_containers({"host": "h1", "containers": {"tags": []}})
    assert errors == []
    # the runner's job container is skipped; nginx runs as docker's image and alice's (another
    # image ID): both are in the project (audit 2026-12-08, finding 2)
    got = {r.project: [c["name"] for c in r.sbom["components"]] for r in results}
    assert got == {
        "container:nginx": ["openssl", "grafana"],  # the fake syft says grafana for alice's
        "container:docker.io/grafana/grafana": ["grafana"],
    }
    nginx = next(r for r in results if r.project == "container:nginx")
    assert nginx.notes == [
        "2 different images run as nginx:1.27: govulncheck and the loaded check wait until one does"
    ]
    save = next(c for c in tools.calls if c[1:3] == ["image", "save"])
    assert save[-1] == "b" * 64  # the image the container runs, not whatever the tag is now
    as_alice = [
        (c[1], e) for c, e in zip(tools.calls, tools.envs, strict=True) if e and e.get("USER") == "alice"
    ]
    assert [what for what, _ in as_alice] == ["ps", "inspect", "image", "image"]
    for _, env in as_alice:
        assert env["XDG_RUNTIME_DIR"] == "/run/user/1000" and env["HOME"] == "/home/alice"
    assert saved and not saved[0].parent.exists()  # the archive dir is removed afterwards
    assert {uid for _, uid in chowned} == {1000}  # archive and its dir handed to alice
    assert str(saved[0]) in {path for path, _ in chowned}
    # syft unpacks images under ARCHIVE_DIR (on disk), not a tmpfs /tmp, and cleans up
    calls = zip(tools.calls, tools.envs, strict=True)
    syft_tmp = [Path(e["TMPDIR"]) for c, e in calls if c[0].endswith("syft") and e]
    assert syft_tmp and all(d.parent == tmp_path and not d.exists() for d in syft_tmp)


def test_agent_syft_as_a_user(tmp_path, monkeypatch):
    a = load_agent()
    pw = pwd.struct_passwd(("alice", "x", 1000, 1000, "", "/home/alice", "/bin/bash"))
    monkeypatch.setattr(a, "ARCHIVE_DIR", str(tmp_path))
    monkeypatch.setattr(a, "which", lambda tool: "/usr/bin/syft")
    chowned = []
    monkeypatch.setattr(a.os, "chown", lambda path, uid, gid: chowned.append((path, uid, gid)))
    seen = {}

    def run(argv, timeout=1800, **kw):
        seen.update(kw)
        return 0, syft_doc(("grafana", "12.3.0")), ""

    monkeypatch.setattr(a, "run", run)
    docs = a.syft("oci-archive:/var/tmp/x/image.tar", as_pw=pw)
    assert docs and seen["user"] == 1000 and seen["group"] == 1000
    assert seen["env"]["HOME"] == "/home/alice" and seen["env"]["SYFT_FILE_METADATA_SELECTION"] == "none"
    work = seen["env"]["TMPDIR"]
    assert chowned == [(work, 1000, 1000)]  # its TMPDIR is the user's


def deb(name: str, version: str, upstream: str = "") -> dict:
    q = f"&upstream={upstream}" if upstream else ""
    purl = f"pkg:deb/debian/{name.replace('+', '%2B')}@{version}?arch=amd64&distro=debian-13{q}"
    return {"type": "library", "name": name, "version": version, "purl": purl}


def test_agent_gives_the_images_own_go_binary_the_image_tag_as_version():
    a = load_agent()

    def comp(
        name, version="UNKNOWN", main=None, purl=None, cpe="cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*"
    ):
        props = [{"name": "syft:package:type", "value": "go-module"}]
        if main:
            props.append({"name": "syft:metadata:mainModule", "value": main})
        return {
            "type": "library",
            "name": name,
            "version": version,
            "cpe": cpe,
            "purl": purl or f"pkg:golang/{name}",
            "properties": props,
        }

    grafana = "github.com/grafana/grafana"
    doc = {
        "components": [
            comp(grafana, main=grafana),  # the image's own binary: gets the tag
            comp(f"{grafana}/apps/advisor", main=grafana),  # a sub-module, not the main one
            comp("github.com/other/tool", main="github.com/other/tool"),  # another binary
            comp(grafana, version="v1.0.0", main=grafana),  # already has a version
            {"type": "library", "name": "grafana", "version": "UNKNOWN", "purl": "pkg:npm/grafana"},
        ]
    }
    out = a.version_from_tag([doc], "docker.io/grafana/grafana", "13.3.1")[0]["components"]
    assert (out[0]["version"], out[0]["purl"], out[0]["cpe"]) == (
        "13.3.1",
        "pkg:golang/github.com/grafana/grafana@13.3.1",
        "cpe:2.3:a:grafana:grafana:13.3.1:*:*:*:*:*:*:*",
    )
    assert {"name": "vulnflow:version-from", "value": "image-tag"} in out[0]["properties"]
    assert out[1:] == doc["components"][1:]  # nothing else touched
    assert doc["components"][0]["version"] == "UNKNOWN"  # the input is not modified
    for tag in ("latest", "trixie", "13.3", "v2.4.1"):  # only release tags count
        changed = a.version_from_tag([doc], "docker.io/grafana/grafana", tag)[0]["components"][0]
        assert (changed["version"] != "UNKNOWN") == (tag in ("13.3", "v2.4.1")), tag
    # qualifiers stay after the version
    q = comp(grafana, main=grafana, purl=f"pkg:golang/{grafana}?type=module", cpe="")
    out = a.version_from_tag([{"components": [q]}], "ghcr.io/grafana/grafana", "13.3.1")[0]
    assert out["components"][0]["purl"] == f"pkg:golang/{grafana}@13.3.1?type=module"
    assert out["components"][0]["cpe"] == ""


def test_agent_reports_a_container_whose_image_was_removed(monkeypatch):
    a = load_agent()

    def no_syft(*args, **kw):
        raise AssertionError("syft must not be asked to pull an image ID")

    monkeypatch.setattr(a, "syft", no_syft)
    for ref in (
        "05c8f9d91118",
        "sha256:" + "05c8f9d9111801716fd2237471586256d8ae62d6c159b756701669f3fcc4d716",
    ):
        with pytest.raises(a.ScanError, match="recreate the container"):
            a.scan_image("docker", ref)
    seen: list[str] = []

    def fake_syft(target, *extra, files=None):
        seen.append(target)
        return []

    monkeypatch.setattr(a, "syft", fake_syft)
    a.scan_image("docker", "opencve-airflow-worker:latest")  # a name, even an odd one: scanned
    a.scan_image("docker", "deadbeefcafe/app:1")
    assert seen == ["docker:opencve-airflow-worker:latest", "docker:deadbeefcafe/app:1"]


def test_agent_drops_pypi_copies_of_apt_python_packages():
    a = load_agent()

    def comp(purl, *paths):
        props = [{"name": f"syft:location:{i}:path", "value": p} for i, p in enumerate(paths)]
        return {
            "type": "library",
            "name": purl.split("/")[-1].split("@")[0],
            "purl": purl,
            "properties": props,
        }

    apt = "/usr/lib/python3/dist-packages/urllib3-2.3.0.dist-info/METADATA"
    doc = {
        "components": [
            comp("pkg:pypi/urllib3@2.3.0", apt),  # apt's python3-urllib3, seen as PyPI: dropped
            comp(
                "pkg:deb/debian/python3-urllib3@2.3.0-3%2Bdeb13u2?distro=debian-13",
                "/var/lib/dpkg/status",
            ),
            comp(
                "pkg:pypi/requests@2.32.5",
                "/usr/local/lib/python3.13/dist-packages/requests-2.32.5.dist-info/METADATA",
            ),
            comp(
                "pkg:pypi/rich@14.0.0",
                "/opt/app/.venv/lib/python3.13/site-packages/rich-14.0.0.dist-info/METADATA",
            ),
            comp(
                "pkg:pypi/idna@3.10",
                apt.replace("urllib3-2.3.0", "idna-3.10"),
                "/opt/app/vendor/idna/METADATA",
            ),
            comp("pkg:pypi/nolocation@1.0"),  # no path: kept
            # syft 1.57.2 on `dir:/` writes root-relative paths: still apt's copy, dropped
            comp("pkg:pypi/pyjwt@2.10.1", apt.replace("urllib3-2.3.0", "pyjwt-2.10.1")[1:]),
            comp(
                "pkg:pypi/pillow@11.1.0",
                "./usr/lib/python3/dist-packages/pillow-11.1.0.egg-info/PKG-INFO",
            ),
            # relative, but not apt's directory: kept
            comp(
                "pkg:pypi/rich@13.0.0",
                "opt/app/.venv/lib/python3.13/site-packages/rich-13.0.0.dist-info/METADATA",
            ),
        ]
    }
    kept = [c["purl"] for c in a.no_apt_python_copies([doc])[0]["components"]]
    assert kept == [
        "pkg:deb/debian/python3-urllib3@2.3.0-3%2Bdeb13u2?distro=debian-13",
        "pkg:pypi/requests@2.32.5",  # pip as root on Debian
        "pkg:pypi/rich@14.0.0",  # a venv
        "pkg:pypi/idna@3.10",  # also found outside apt's directory
        "pkg:pypi/nolocation@1.0",
        "pkg:pypi/rich@13.0.0",
    ]
    assert len(doc["components"]) == 9  # the input is not modified


def test_agent_tracks_only_the_running_kernel():
    a = load_agent()
    pkgs = [
        deb("libc6", "2.41-12"),
        deb("linux-base", "4.12.1"),  # not from the kernel source: kept
        deb("linux-image-6.12.116+deb13-cloud-amd64", "6.12.116-1", "linux-signed-amd64%406.12.116%2B1"),
        deb("linux-image-6.12.117+deb13-cloud-amd64", "6.12.117-1", "linux-signed-amd64%406.12.117%2B1"),
        deb("linux-headers-6.12.117+deb13-cloud-amd64", "6.12.117-1", "linux"),
        deb("linux-image-cloud-amd64", "6.12.117-1", "linux-signed-amd64%406.12.117%2B1"),
        deb("linux-libc-dev", "6.12.117-1", "linux"),
        # syft's entries from /boot/vmlinuz-*: dropped whatever runs
        {
            "name": "linux-kernel",
            "version": "6.12.117+deb13-cloud-amd64",
            "purl": "pkg:generic/linux-kernel@6.12.117%2Bdeb13-cloud-amd64",
        },
        {"name": "linux-kernel", "version": "7.3.5", "purl": "pkg:generic/linux-kernel@7.3.5"},
    ]

    def names(docs):
        return [c["name"] for d in docs for c in d["components"]]

    # booted the Debian kernel: only its image and headers stay
    got = a.running_kernel_only([a.bom(list(pkgs))], "6.12.117+deb13-cloud-amd64")
    assert names(got) == [
        "libc6",
        "linux-base",
        "linux-image-6.12.117+deb13-cloud-amd64",
        "linux-headers-6.12.117+deb13-cloud-amd64",
    ]
    # booted a self-built kernel: every Debian kernel goes, the running one is added by CPE
    got = a.running_kernel_only([a.bom(list(pkgs))], "7.3.5-hardened1")
    assert names(got) == ["libc6", "linux-base", "linux_kernel"]
    kernel = got[-1]["components"][0]
    assert kernel["version"] == "7.3.5"
    assert kernel["cpe"] == "cpe:2.3:o:linux:linux_kernel:7.3.5:*:*:*:*:*:*:*"
    # a container has no kernel: linux-libc-dev and friends are dropped
    assert names(a.no_kernel_packages([a.bom(list(pkgs))])) == ["libc6", "linux-base"]
    # self-built with `make bindeb-pkg` (source linux-upstream): every such package goes,
    # the running one and the older ones alike; the running kernel is added by CPE
    built = [
        deb("linux-image-7.3.6", "7.3.6-1", "linux-upstream"),
        deb("linux-headers-7.3.6", "7.3.6-1", "linux-upstream"),
        deb("linux-image-7.3.5", "7.3.5-1", "linux-upstream"),
        deb("linux-libc-dev", "7.3.6-1", "linux-upstream"),
    ]
    got = a.running_kernel_only([a.bom(list(pkgs) + built)], "7.3.6")
    assert names(got) == ["libc6", "linux-base", "linux_kernel"]
    assert got[-1]["components"][0]["cpe"] == "cpe:2.3:o:linux:linux_kernel:7.3.6:*:*:*:*:*:*:*"
    assert names(a.no_kernel_packages([a.bom(built)])) == []


def test_agent_host_project_is_all_or_nothing(tmp_path, monkeypatch, capsys):
    a = load_agent()
    cfg = {
        "vulnflow_agent_config": 1,
        "host": "mbp",
        "dt_url": "https://vf.ts.net:8180",
        "host_project": {
            "name": "host:mbp",
            "version": "",
            "tags": ["team-users"],
            "scans": ["brew", "languages"],
        },
        "containers": None,
        "code": [],
        "language_paths": ["tools"],
        "cpe_map": {},
    }
    cfg_file = agent_files(tmp_path, cfg)
    monkeypatch.setattr(a.Path, "home", staticmethod(lambda: tmp_path))
    (tmp_path / "tools").mkdir()
    opener = FakeUrlopen()
    monkeypatch.setattr(a.urllib.request, "urlopen", opener)
    monkeypatch.setattr(a, "os_version", lambda: "macos-27.2")
    which = {"syft": "/opt/homebrew/bin/syft"}
    monkeypatch.setattr(a, "which", which.get)
    monkeypatch.setattr(a, "user_tool", lambda tool: None)  # no brew, no npm

    # no Homebrew is "nothing to scan" for brew; languages still worked -> upload
    monkeypatch.setattr(
        a,
        "run",
        FakeTools({"syft dir:" + str(tmp_path / "tools"): (0, syft_doc(("black", "25.1")), "")}),
    )
    assert a.main(["--config", str(cfg_file)]) == 0
    assert "skipped brew (Homebrew not found)" in capsys.readouterr().out
    assert len(opener.requests) == 1

    # a failing scan means no upload at all for the host project
    monkeypatch.setattr(a, "run", FakeTools({"syft dir:" + str(tmp_path / "tools"): (1, "", "boom")}))
    assert a.main(["--config", str(cfg_file)]) == 1
    assert "FAIL  host:mbp" in capsys.readouterr().out and len(opener.requests) == 1

    # --dry-run scans but neither reads the key nor uploads
    (tmp_path / "agent" / "key").unlink()
    monkeypatch.setattr(
        a,
        "run",
        FakeTools({"syft dir:" + str(tmp_path / "tools"): (0, syft_doc(("black", "25.1")), "")}),
    )
    assert a.main(["--config", str(cfg_file), "--dry-run"]) == 0
    assert "plan  host:mbp@macos-27.2" in capsys.readouterr().out and len(opener.requests) == 1


def test_agent_rejects_bad_config(tmp_path):
    a = load_agent()
    f = tmp_path / "c.json"
    for bad in ({"host": "x"}, {"vulnflow_agent_config": 1, "dt_url": "file:///etc/passwd"}):
        f.write_text(json.dumps(bad), encoding="utf-8")
        with pytest.raises(SystemExit):
            a.load_config(f)


# --- check-updates (vulnflow/upstreams.py) ---------------------------------------------


def _rel(tag: str, day: str, *, pre: bool = False, draft: bool = False) -> dict[str, Any]:
    return {"tag_name": tag, "published_at": f"{day}T12:00:00Z", "prerelease": pre, "draft": draft}


UPSTREAM_ROUTES: dict[str, object] = {
    "GET DefectDojo/django-DefectDojo/releases": [
        _rel("3.5.300", "2026-11-24"),
        _rel("nightly-dev", "2025-05-24", pre=True),
        _rel("3.5.202", "2026-11-12"),
        _rel("3.5.201", "2026-11-10"),
        _rel("3.5.200", "2026-11-08"),
    ],
    "GET opencve/opencve/releases": [_rel("v3.1.0", "2026-08-14"), _rel("v3.0.0", "2026-06-24")],
    "GET DependencyTrack/dependency-track/releases": [
        _rel("4.14.9", "2026-11-01"),
        _rel("5.2.3", "2026-11-22"),
        _rel("5.2.2", "2026-11-10"),
        _rel("5.3.0-rc.1", "2026-11-01", pre=True),
    ],
    "GET valkey-io/valkey/releases": [
        _rel("9.2.0", "2026-11-19"),
        _rel("9.1.4", "2026-11-18"),
        _rel("9.0.8", "2026-11-18"),
        _rel("8.1.12", "2026-11-18"),
        _rel("9.1.3", "2026-10-26"),
    ],
    "GET anchore/syft/releases": [_rel("v1.57.2", "2026-11-01")],
    "GET cdxgen/cdxgen/releases": [_rel("v13.10.0", "2026-11-01")],
}


def _upstream_root(tmp_path: Path, running_dd: str) -> tuple[Path, Path]:
    (tmp_path / "stacks/dependency-track").mkdir(parents=True)
    (tmp_path / "stacks/dependency-track/docker-compose.yml").write_text(
        "services:\n  apiserver:\n    image: ghcr.io/dependencytrack/apiserver:5.2.2\n"
    )
    (tmp_path / ".env.example").write_text("DD_REF=3.5.201\nOPENCVE_REF=v3.1.0\n")
    (tmp_path / "stacks/defectdojo").mkdir(parents=True)
    (tmp_path / "stacks/defectdojo/override.yml").write_text(
        "services:\n  valkey:\n    <<: *restart\n"
        "    image: valkey/valkey:9.1.4-alpine@sha256:" + "a" * 64 + "\n"
    )
    (tmp_path / "deploy/forgejo").mkdir(parents=True)
    (tmp_path / "deploy/forgejo/sbom.yml").write_text(
        "env:\n  SYFT_VERSION: v1.57.2\n  CDXGEN_VERSION: v13.10.0  # by hand\n"
        "run: echo ${CDXGEN_VERSION}\n"
    )
    env_file = tmp_path / ".env"
    env_file.write_text(f"DD_REF='{running_dd}'\nOPENCVE_REF=v3.1.0\n")
    return tmp_path, env_file


def test_image_tag_and_version() -> None:
    from vulnflow.upstreams import image_tag, image_version

    digest = "@sha256:" + "b" * 64
    assert image_tag("valkey/valkey:9.1.2-alpine" + digest) == "9.1.2-alpine"
    assert image_tag("localhost:5000/redis") == ""  # a registry port is not a tag
    assert image_tag("ghcr.io/dependencytrack/apiserver:5.2.2") == "5.2.2"
    assert (image_version("9.1.4-alpine"), image_version("v1.2"), image_version("latest")) == (
        "9.1.4",
        "v1.2",
        "",
    )


def test_upstream_releases_skip_prereleases_drafts_and_odd_tags() -> None:
    from vulnflow.upstreams import releases

    t = FakeTransport(
        {
            "GET x/y/releases": [
                _rel("1.2.0", "2026-01-02"),
                _rel("1.3.0", "2026-01-03", draft=True),
                _rel("1.4.0-rc1", "2026-01-04", pre=True),
                _rel("latest", "2026-01-05"),
                _rel("1.10.0", "2026-01-06"),
            ]
        }
    )
    assert [r.tag for r in releases("x/y", transport=t)] == ["1.10.0", "1.2.0"]
    assert t.calls[0][1] == "https://api.github.com/repos/x/y/releases?per_page=50"


def test_check_updates_cooldown_ready_and_major_line(tmp_path: Path) -> None:
    from datetime import UTC, datetime

    from vulnflow.upstreams import check, report

    root, env_file = _upstream_root(tmp_path, running_dd="3.5.200")
    now = datetime(2026, 11, 24, 18, 0, tzinfo=UTC)
    running_valkey = "9.1.2-alpine"
    statuses = check(root, env_file, FakeTransport(UPSTREAM_ROUTES), now, "5.2.2", running_valkey)
    st = {s.component.name: s for s in statuses}

    dojo = st["dojo"]
    assert (dojo.running, dojo.pinned) == ("3.5.200", "3.5.201")
    assert dojo.upstream and dojo.upstream.tag == "3.5.202"  # 3.5.300 is 0 days old
    assert dojo.waiting and dojo.waiting.tag == "3.5.300"
    text = "\n".join(dojo.lines())
    assert "UPDATE 3.5.202" in text and "bump DD_REF in .env.example" in text
    assert "READY  3.5.201 is pinned: ./vulnflow.sh upgrade dojo" in text
    assert "3.5.300 (cooldown until 2026-12-01)" in text

    assert not st["opencve"].actionable  # v3.1.0 everywhere
    assert st["opencve"].lines() == ["OpenCVE: running v3.1.0, pinned v3.1.0"]

    dt = st["dtrack"]  # 4.x line ignored; 5.2.3 still in the cooldown
    assert dt.pinned == "5.2.2" and dt.upstream and dt.upstream.tag == "5.2.2"
    assert dt.waiting and dt.waiting.tag == "5.2.3"
    assert not dt.actionable

    vk = st["valkey"]  # variant and digest stripped; 9.1.4 and 9.2.0 still in the cooldown
    assert (vk.running, vk.pinned) == ("9.1.2", "9.1.4")
    assert vk.upstream and vk.upstream.tag == "9.1.3"
    assert vk.waiting and vk.waiting.tag == "9.2.0"  # same major; 8.1.12 ignored
    assert vk.lines() == [
        "Valkey (DefectDojo): running 9.1.2, pinned 9.1.4",
        "  READY  9.1.4 is pinned: ./vulnflow.sh dojo-up",
        "  new    9.2.0 (cooldown until 2026-11-26)",
    ]
    assert "Nothing to do." not in report(list(st.values()))


def test_check_updates_covers_the_forgejo_workflows_tools(tmp_path: Path) -> None:
    from datetime import UTC, datetime

    from vulnflow.upstreams import SBOM_WORKFLOW, check, report, workflow_version

    root, env_file = _upstream_root(tmp_path, running_dd="3.5.201")
    now = datetime(2026, 12, 23, 18, 0, tzinfo=UTC)
    routes = {
        **UPSTREAM_ROUTES,
        "GET cdxgen/cdxgen/releases": [
            _rel("v13.11.0", "2026-12-20"),
            _rel("v13.10.1", "2026-12-16"),
            _rel("v13.10.0", "2026-12-15"),
        ],
    }
    st = {s.component.name: s for s in check(root, env_file, FakeTransport(routes), now, "", "")}
    assert st["cdxgen"].actionable and st["cdxgen"].lines() == [
        "cdxgen (Forgejo workflow): pinned v13.10.0",  # nothing runs on the server
        "  UPDATE v13.10.1 released 2026-12-16: bump CDXGEN_VERSION and both sha256 in "
        "deploy/forgejo/sbom.yml by hand, then update the repositories' copies",
        "  new    v13.11.0 (cooldown until 2026-12-27)",
    ]
    assert not st["syft"].actionable
    assert st["syft"].lines() == ["syft (Forgejo workflow): pinned v1.57.2"]

    (root / SBOM_WORKFLOW).write_text("env: {}\n")  # a renamed key is an error, not silence
    out = report(check(root, env_file, FakeTransport(routes), now, "", ""))
    assert "ERROR  release check failed: no SYFT_VERSION in deploy/forgejo/sbom.yml" in out

    # the keys as the real workflow writes them
    real = Path(__file__).resolve().parent.parent / SBOM_WORKFLOW
    for key in ("SYFT_VERSION", "CDXGEN_VERSION"):
        assert re.fullmatch(r"v\d+\.\d+\.\d+", workflow_version(real, key)), key


def test_check_updates_nothing_to_do_and_errors(tmp_path: Path) -> None:
    from datetime import UTC, datetime

    from vulnflow.upstreams import check, report

    root, env_file = _upstream_root(tmp_path, running_dd="3.5.201")
    (root / ".env.example").write_text("DD_REF=3.5.202\nOPENCVE_REF=v3.1.0\n")
    env_file.write_text("DD_REF=3.5.202\nOPENCVE_REF=v3.1.0\n")
    now = datetime(2026, 11, 20, tzinfo=UTC)  # 3.5.202 and 5.2.3 not out of cooldown / released
    routes = dict(UPSTREAM_ROUTES)
    vk = "9.1.4-alpine@sha256:" + "a" * 64
    out = report(check(root, env_file, FakeTransport(routes), now, "5.2.2", vk))
    assert out.endswith("Nothing to do."), out

    routes["GET valkey-io/valkey/releases"] = [_rel("9.1.5", "2026-11-01")]  # ready: bump it
    out = report(check(root, env_file, FakeTransport(routes), now, "5.2.2", vk))
    assert "  UPDATE 9.1.5 released 2026-11-01: bump the valkey image (tag and digest) in " in out
    routes["GET valkey-io/valkey/releases"] = UPSTREAM_ROUTES["GET valkey-io/valkey/releases"]

    routes["GET opencve/opencve/releases"] = Response(500, b"boom", {})
    out = report(check(root, env_file, FakeTransport(routes), now, "5.2.2", vk))
    assert "OpenCVE: running v3.1.0, pinned v3.1.0\n  ERROR  release check failed:" in out
    assert "Nothing to do." not in out


# --- upgrade auto (upstreams.upgrade_plan, vulnflow.sh upgrade auto) --------------------
PG18 = "postgres:18.7-alpine@sha256:" + "a" * 64


def _compose_cfg(**images: str) -> dict[str, Any]:
    return {"services": {name: {"image": ref} for name, ref in images.items()} | {"web": {}}}


def test_upgrade_plan_images_refs_and_postgres_major(tmp_path: Path) -> None:
    from vulnflow.upstreams import upgrade_plan

    env, example = tmp_path / ".env", tmp_path / ".env.example"
    example.write_text("DD_REF=3.5.301\nOPENCVE_REF=v3.1.0\n")
    env.write_text("DD_REF=3.5.300\nOPENCVE_REF=v3.1.0\n")
    api = "ghcr.io/dependencytrack/apiserver"
    cfg = _compose_cfg(apiserver=f"{api}:5.2.3", postgres=PG18, frontend="fe:1", gone="x:1")
    running = f"apiserver\t{api}:5.2.2\npostgres\t{PG18}\nfrontend\tfe:1\n"
    plan = [str(x) for x in upgrade_plan("dtrack", cfg, running, env, example)]
    # a service without a container (not installed) and one without an image are left alone
    assert plan == [f"upgrade dtrack apiserver {api}:5.2.2 -> {api}:5.2.3"]

    # a digest bump under the same tag counts; a postgres minor too
    pg_new = "postgres:18.8-alpine@sha256:" + "b" * 64
    cfg = _compose_cfg(postgres=pg_new, valkey="valkey/valkey:9.1.4@sha256:" + "c" * 64)
    running = f"postgres\t{PG18}\nvalkey\tvalkey/valkey:9.1.4@sha256:{'d' * 64}\n"
    plan = [str(x) for x in upgrade_plan("dojo", cfg, running, env, example)]
    assert plan[0] == "upgrade dojo DD_REF 3.5.300 -> 3.5.301"
    assert plan[1] == f"upgrade dojo postgres {PG18} -> {pg_new}"
    assert plan[2].startswith("upgrade dojo valkey valkey/valkey:9.1.4@sha256:dddd")

    # a postgres major is never done automatically
    cfg = _compose_cfg(db="docker.io/library/postgres:19.1-alpine")
    plan = [str(x) for x in upgrade_plan("chat", cfg, f"db\t{PG18}\n", env, example)]
    assert plan == [
        "manual chat db postgres 18 -> 19: a major upgrade needs a dump and restore into a "
        "new volume (not done automatically)"
    ]

    # only forward: a ref deployed by hand ahead of the pin (--now) is not undone
    env.write_text("DD_REF=3.5.400\nOPENCVE_REF=v3.1.0\n")
    assert upgrade_plan("dojo", {}, "", env, example) == []
    assert upgrade_plan("opencve", {}, "", env, example) == []


def test_opencve_postgres_stays_on_upstreams_major() -> None:
    # Dependabot PR #310 moved it to 18, which can't read the existing data directory. Change
    # this only together with a planned dump and restore.
    text = (ROOT / "stacks" / "opencve" / "docker-compose.override.yaml").read_text()
    assert re.findall(r"^\s*image:.*\bpostgres:(\d+)\S*-trixie@", text, re.M) == ["15"]
    # the name Dependabot gives docker.io/library/postgres needs its own ignore entry
    dependabot = (ROOT / ".github" / "dependabot.yml").read_text()
    assert '- dependency-name: "library/postgres"\n        versions: [">= 16"]\n' in dependabot


def test_upgrade_plan_cli(tmp_path: Path, capsys) -> None:
    from vulnflow.__main__ import main

    (tmp_path / ".env").write_text("OPENCVE_REF=v3.0.0\n")
    (tmp_path / ".env.example").write_text("OPENCVE_REF=v3.1.0\n")
    cfg, ctr = tmp_path / "c.json", tmp_path / "c.txt"
    cfg.write_text(json.dumps(_compose_cfg(redis="redis:8.12.0-trixie")))
    ctr.write_text("redis\tredis:8.10.3-trixie\n")
    rc = main(
        [
            "--env-file",
            str(tmp_path / ".env"),
            "upgrade-plan",
            "opencve",
            "--config",
            str(cfg),
            "--containers",
            str(ctr),
            "--example",
            str(tmp_path / ".env.example"),
        ]
    )
    assert rc == 0
    assert capsys.readouterr().out.splitlines() == [
        "upgrade opencve OPENCVE_REF v3.0.0 -> v3.1.0",
        "upgrade opencve redis redis:8.10.3-trixie -> redis:8.12.0-trixie",
    ]


def _fake_upgrade_root(tmp_path: Path, pinned_pg: str, report_to: str = "") -> tuple[Path, dict]:
    """vulnflow.sh in a scratch root with a fake docker: only the DT stack is installed."""
    import os
    import shutil
    import sys

    root = tmp_path / "root"
    root.mkdir()
    shutil.copy(ROOT / "vulnflow.sh", root / "vulnflow.sh")
    (root / "vulnflow").symlink_to(ROOT / "vulnflow")
    (root / ".env").write_text(f"VULNFLOW_REPORT_TO={report_to}\n")
    (root / ".env.example").write_text("")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    cfg = tmp_path / "dt.json"
    api = "ghcr.io/dependencytrack/apiserver:5.2.2"
    cfg.write_text(json.dumps(_compose_cfg(apiserver=api, postgres=pinned_pg)))
    calls = tmp_path / "docker.calls"
    (bin_dir / "docker").write_text(
        "#!/bin/sh\n"
        f'echo "$*" >>"{calls}"\n'
        'case "$*" in\n'
        "  'volume inspect'*) exit 1 ;;\n"
        f"  *'config --format json'*) cat '{cfg}' ;;\n"
        "  *'ps -aq'*) printf 'c1\\nc2\\n' ;;\n"
        f"  'inspect '*c1) printf 'apiserver\\t{api}\\n' ;;\n"
        f"  'inspect '*c2) printf 'postgres\\t{PG18}\\n' ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n"
    )
    (bin_dir / "python3").write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    (bin_dir / "sendmail").write_text(f'#!/bin/sh\ncat >"{tmp_path / "mail.txt"}"\n')
    for f in bin_dir.iterdir():
        f.chmod(0o755)
    env = {"PATH": f"{bin_dir}:{os.environ['PATH']}", "HOME": str(tmp_path)}
    return root, env


def _run_upgrade_auto(root: Path, env: dict, *args: str) -> subprocess.CompletedProcess[str]:
    import shutil

    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("no bash")
    return subprocess.run(  # noqa: S603 - our script in a scratch root
        [bash, str(root / "vulnflow.sh"), "upgrade", "auto", *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )


def test_upgrade_auto_does_nothing_when_everything_runs_the_pins(tmp_path: Path) -> None:
    root, env = _fake_upgrade_root(tmp_path, PG18)
    r = _run_upgrade_auto(root, env)
    assert r.returncode == 0, r.stderr
    assert "Every stack runs what the repository pins" in r.stdout
    assert not (root / "data/upgrade.lock").exists()  # released


def test_upgrade_auto_dry_run_lists_a_pending_bump_and_changes_nothing(tmp_path: Path) -> None:
    pg_new = "postgres:18.8-alpine@sha256:" + "b" * 64
    root, env = _fake_upgrade_root(tmp_path, pg_new)
    r = _run_upgrade_auto(root, env, "--dry-run")
    assert r.returncode == 0, r.stderr
    assert f"upgrade dtrack postgres {PG18} -> {pg_new}" in r.stdout
    assert "dry run: nothing changed" in r.stdout
    calls = (tmp_path / "docker.calls").read_text()
    assert "up -d" not in calls and "pg_dumpall" not in calls


def test_upgrade_auto_leaves_a_postgres_major_to_a_person_and_fails(tmp_path: Path) -> None:
    root, env = _fake_upgrade_root(tmp_path, "postgres:19.1-alpine", report_to="ops@example.org")
    dry = _run_upgrade_auto(root, env, "--dry-run")
    assert dry.returncode == 0, dry.stderr  # a dry run only reports
    assert "manual dtrack postgres postgres 18 -> 19" in dry.stdout
    assert not (tmp_path / "mail.txt").exists()

    r = _run_upgrade_auto(root, env)
    assert r.returncode == 1  # the update script's mail shows it
    assert "dtrack: NOT UPGRADED, needs a person" in r.stdout
    calls = (tmp_path / "docker.calls").read_text()
    assert "up -d" not in calls and "pg_dumpall" not in calls  # nothing touched
    mail = (tmp_path / "mail.txt").read_text()
    assert mail.startswith("To: ops@example.org\nSubject: vulnflow upgrade auto on ")
    assert ": FAILED\n" in mail.splitlines()[1] + "\n" and "needs a person" in mail


# ---- report ------------------------------------------------------------------------------


def _dt_finding(comp: str, version: str, vuln: str, severity: str, suppressed: bool = False) -> dict:
    return {
        "component": {"uuid": f"c-{comp}", "name": comp, "version": version},
        "vulnerability": {"uuid": f"v-{vuln}", "vulnId": vuln, "source": "NVD", "severity": severity},
        "analysis": {"isSuppressed": suppressed},
    }


def _report_portfolio() -> FakePortfolio:
    def proj(uuid, name, version, tag, active=True):
        return {
            "uuid": uuid,
            "name": name,
            "version": version,
            "active": active,
            "tags": [{"name": tag}, {"name": "kind-host"}],
            "lastBomImport": 1_800_000_000_000,
        }

    return FakePortfolio(
        [
            proj("p1", "host:web01", "debian-13", "team-sysadm"),
            proj("p2", "container:grafana", "13.3.1", "team-dev"),
            proj("p3", "container:grafana", "13.3.0", "team-dev", active=False),
        ],
        {
            "p1": [
                _dt_finding("openssl", "3.5.1", "CVE-2026-0001", "HIGH"),
                _dt_finding("curl", "8.14.1", "CVE-2026-0002", "LOW"),
                _dt_finding("perl", "5.40", "CVE-2026-0003", "CRITICAL", suppressed=True),
            ],
            "p2": [_dt_finding("grafana", "13.3.1", "CVE-2026-0004", "MEDIUM")],
            "p3": [_dt_finding("grafana", "13.3.0", "CVE-2026-0009", "CRITICAL")],
        },
    )


def test_report_findings_baseline_then_new_resolved_and_kev(inv):
    from vulnflow import report as rp

    fake = _report_portfolio()
    dt = DependencyTrack("http://dt", "k", transport=fake)
    errors: list[str] = []
    first = rp.collect_findings(inv, dt, errors)
    assert errors == []
    # suppressed findings and inactive project versions are left out; keys carry no versions
    assert sorted(first) == [
        "dev|container:grafana|grafana|CVE-2026-0004",
        "sysadm|host:web01|curl|CVE-2026-0002",
        "sysadm|host:web01|openssl|CVE-2026-0001",
    ]
    base = rp.findings_section(None, first, set(), weekly=False)
    assert "baseline of 3 open findings" in base.text() and not base.notable

    saved = json.loads(json.dumps({k: f.to_json() for k, f in first.items()}))
    # a new package version with the same CVE is not new; curl fixed; two new ones
    fake.findings["p1"] = [
        _dt_finding("openssl", "3.5.2", "CVE-2026-0001", "HIGH"),
        _dt_finding("zlib", "1.3", "CVE-2026-0005", "LOW"),
        _dt_finding("sudo", "1.9", "CVE-2026-0006", "CRITICAL"),
    ]
    fake.findings["p2"].append(_dt_finding("grafana", "13.3.1", "CVE-2026-0007", "MEDIUM"))
    now = rp.collect_findings(inv, dt, errors)
    daily = rp.findings_section(saved, now, {"CVE-2026-0007"}, weekly=False)
    assert daily.notable
    para, table = daily.blocks
    assert isinstance(para, rp.Para) and isinstance(table, rp.Table)
    assert para.text == (
        "**3** new, **1** resolved or suppressed since the last daily report; "
        "**2** new P1/P2, critical, high or KEV."
    )
    # not ranked here (no tier, no reasons): KEV first, then by severity; LOW only counted
    assert table.rows == [
        [
            "",
            "medium",
            "`CVE-2026-0007`",
            "**KEV**",
            "`grafana` 13.3.1",
            "`container:grafana@13.3.1`",
            "",
            "1",
        ],
        ["", "critical", "`CVE-2026-0006`", "", "`sudo` 1.9", "`host:web01@debian-13`", "", "1"],
    ]

    weekly = rp.findings_section(saved, now, set(), weekly=True)
    per_team = weekly.blocks[-1]
    assert isinstance(per_team, rp.Table)
    assert per_team.header == [
        "Team",
        "Open",
        "critical",
        "high",
        "medium",
        "low",
        "Other new",
        "Resolved",
    ]
    assert per_team.rows == [
        ["dev", "2", "0", "0", "2", "0", "1", "0"],
        ["sysadm", "3", "1", "1", "0", "1", "1", "1"],
    ]


def test_report_orders_exposed_and_critical_first_with_blast_radius():
    """Step 6: internet-facing or KEV first, then critical assets, then the rest (by tier
    inside each), and per row how many projects have that component version open."""
    from vulnflow import report as rp

    def of(project: str, vid: str, tier: int, **kw: Any) -> Any:
        base: dict[str, Any] = {"component": "openssl", "version": "3.0.1"} | kw
        return rp.OpenFinding(
            "sysadm",
            project,
            "1",
            base["component"],
            base["version"],
            vid,
            "HIGH",
            tier=tier,
            exposure=kw.get("exposure", ""),
            criticality=kw.get("criticality", ""),
        )

    current = {
        f.key: f
        for f in (
            of("host:a", "CVE-1", 1, criticality="critical"),
            of("host:b", "CVE-2", 2, exposure="internet"),
            of("host:c", "CVE-3", 1),
            of("host:d", "CVE-4", 3),  # KEV: exploited
            of("host:e", "CVE-1", 2, criticality="critical"),
            of("host:f", "CVE-1", 2),
            of("host:g", "CVE-1", 2, version="3.0.2"),  # another version: not counted
        )
    }
    sec = rp.findings_section({}, current, {"CVE-4"}, weekly=False)
    table = sec.blocks[1]
    assert isinstance(table, rp.Table) and table.header[-1] == "Projects"
    got = [(r[2], r[5], r[-1]) for r in table.rows]
    assert got == [
        ("`CVE-2`", "`host:b@1`", "1"),  # internet-facing, P2
        ("`CVE-4`", "`host:d@1`", "1"),  # KEV, P3: still in the first group
        ("`CVE-1`", "`host:a@1`", "3 (2 critical)"),  # critical asset
        ("`CVE-1`", "`host:e@1`", "3 (2 critical)"),
        ("`CVE-3`", "`host:c@1`", "1"),  # the rest, P1 before P2
        ("`CVE-1`", "`host:f@1`", "3 (2 critical)"),
        ("`CVE-1`", "`host:g@1`", "1"),
    ]


def test_report_accepted_risks_and_unknown_context(inv, tmp_path):
    from datetime import date

    from vulnflow import report as rp
    from vulnflow.clients import DTProject
    from vulnflow.config import AssetContext

    def p(name: str) -> DTProject:
        return DTProject(f"u-{name}", name, "1", True, [])

    flagged = [
        ("sysadm", p("host:old"), AssetContext(eol=True, review="2026-10-01")),
        ("dev", p("code:pos"), AssetContext(certified=True, review="2027-06-01")),
        ("virt", p("host:esx"), AssetContext(eol=True, certified=True)),
    ]
    finding = rp.OpenFinding("sysadm", "host:old", "1", "openssl", "1.0", "CVE-9", "HIGH", tier=2)
    current = {finding.key: finding}
    sec = rp.accepted_risks_section(flagged, current, date(2026, 11, 27))
    assert sec.notable  # one is past its review date
    para, table = sec.blocks
    assert isinstance(para, rp.Para) and "**3** project(s)" in para.text and "**1** past" in para.text
    assert isinstance(table, rp.Table)
    assert table.header == ["Project", "Team", "Flag", "Review", "Open P1/P2", "Open"]
    assert table.rows == [
        ["`host:old@1`", "sysadm", "eol", "**overdue** (2026-10-01)", "1", "1"],
        ["`host:esx@1`", "virt", "eol, certified", "none set", "0", "0"],
        ["`code:pos@1`", "dev", "certified", "2027-06-01", "0", "0"],
    ]
    calm = rp.accepted_risks_section(flagged[1:], current, date(2026, 11, 27))
    assert not calm.notable
    assert "No project" in rp.accepted_risks_section([], current, date(2026, 11, 27)).text()

    unknown = rp.unknown_context_section(["host:z", "container:a"])
    assert "**2** active project(s)" in unknown.text() and not unknown.notable
    items = unknown.blocks[1]
    assert isinstance(items, rp.Items) and items.items == ["`container:a`", "`host:z`"]
    assert "Every active project" in rp.unknown_context_section([]).text()

    # review in machines.toml: a TOML date or a string, only next to eol/certified
    from vulnflow.config import load_machines

    f = tmp_path / "m.toml"
    f.write_text('[projects."host:old"]\neol = true\nreview = 2027-03-01\n')
    assert load_machines(f, inv.teams).projects["host:old"].review == "2027-03-01"
    f.write_text('[projects."host:old"]\ncertified = true\nreview = "2027-03-01"\n')
    assert load_machines(f, inv.teams).projects["host:old"].review == "2027-03-01"
    for bad in (
        'exposure = "internal"\nreview = 2027-03-01',  # not eol/certified
        'eol = true\nreview = "next year"',
        'eol = true\nreview = "2027-02-30"',
        "eol = true\nreview = 2027-03-01T10:00:00",
    ):
        f.write_text(f'[projects."host:old"]\n{bad}\n')
        with pytest.raises(SystemExit):
            load_machines(f, inv.teams)


def test_report_alerts_since_last_run_best_tier_per_team_and_cve():
    from vulnflow.report import Para, Table, alerts_section

    def line(at, cve, tier, team="sysadm", **kw):
        return json.dumps(
            {"received_at": at, "cve": cve, "team": team, "tier": tier, "tier_name": f"P{tier}", **kw}
        )

    log_lines = [
        line("2026-11-24T10:00:00Z", "CVE-2021-44228", 1, cvss31=10.0, kev=True, epss=0.97),
        line("2026-11-25T08:00:00Z", "CVE-2026-1111", 2, cvss31=8.1),
        line(
            "2026-11-25T09:00:00Z",
            "CVE-2026-1111",
            1,
            cvss31=8.1,
            kev=True,
            epss=0.5,
            title="FortiOS heap overflow",
            products=["Fortinet Fortios"],
            notify="kev",
        ),
        line("2026-11-25T09:30:00Z", "CVE-2026-2222", 3, cvss31=5.0),
        "not json",
        "",
    ]
    sec, newest = alerts_section(log_lines, "2026-11-24T12:00:00Z")
    assert newest == "2026-11-25T09:30:00Z"
    assert sec.notable
    (table,) = sec.blocks
    assert isinstance(table, Table)
    # the same what/why as the chat line (receiver.alert_line)
    assert table.header == ["Tier", "CVE", "What", "Why", "Team", "CVSS", "KEV", "EPSS"]
    assert table.rows == [
        [
            "**P1**",
            "`CVE-2026-1111`",
            "FortiOS heap overflow (Fortinet Fortios)",
            "added to KEV",
            "sysadm",
            "8.1",
            "**KEV**",
            "0.500",
        ]
    ]
    quiet, newest2 = alerts_section(log_lines, newest)
    assert (quiet.notable, quiet.blocks, newest2) == (False, [Para("None.")], newest)


def test_report_kev_section_from_kev_watch_log(inv, tmp_path):
    from datetime import UTC, datetime

    from vulnflow import kevwatch
    from vulnflow.report import Para, Table, kev_section

    log = tmp_path / "kev-new.jsonl"
    hits = kevwatch.match(
        inv,
        [
            _kev_entry("CVE-2026-0011", "Citrix", "NetScaler", "2026-11-25", "Known"),
            _kev_entry("CVE-2026-0012", "Acme", "Widget", "2026-11-24"),
        ],
        [("dev", "code:web@2", "openssl 3.0.1", "CVE-2026-0012")],
    )
    kevwatch.append_log(log, hits, now=datetime(2026, 11, 26, 6, 0, tzinfo=UTC))
    sec, newest = kev_section(log.read_text().splitlines(), "2026-11-25T00:00:00+00:00")
    assert newest == "2026-11-26T06:00:00+00:00" and sec.notable
    (table,) = sec.blocks
    assert isinstance(table, Table) and table.header == [
        "Added",
        "CVE",
        "Catalog",
        "Vulnerability",
        "Hits",
    ]
    assert table.rows == [
        [
            "2026-11-25",
            "`CVE-2026-0011`",
            "CISA KEV",
            "Citrix NetScaler: NetScaler bug **(ransomware use)**",
            "network follows",
        ],
        ["2026-11-24", "`CVE-2026-0012`", "CISA KEV", "Acme Widget: Widget bug", "findings in dev"],
    ]
    again, _ = kev_section(log.read_text().splitlines(), newest)
    assert (again.notable, again.blocks) == (False, [Para("None.")])
    # an entry that hits nothing is listed, but doesn't make a quiet daily report go out
    kevwatch.append_log(
        log,
        kevwatch.match(inv, [_kev_entry("CVE-2026-0013", "Acme", "Gadget", "2026-11-26")], []),
        now=datetime(2026, 11, 27, tzinfo=UTC),
    )
    lone, _ = kev_section(log.read_text().splitlines(), newest)
    assert not lone.notable and isinstance(lone.blocks[0], Table)
    assert lone.blocks[0].rows[0][4] == "nothing of ours"


def test_report_findings_link_to_defectdojo_and_dt_with_paths(monkeypatch):
    from vulnflow import report as rp
    from vulnflow.__main__ import _dt_ui_url

    f = rp.OpenFinding(
        "users",
        "host:mbp13",
        "macos-27.2.1",
        "ffmpeg",
        "9.0.2",
        "CVE-2026-125181",
        "HIGH",
        tier=3,
        reasons=["CVSS 7.0 >= 7.0"],
        component_uuid="c-uuid",
    )
    links = rp.Links("https://vf.example.ts.net:8280/", "https://vf.example.ts.net:8181")
    paths = ["/opt/homebrew/Cellar/ffmpeg/9.0.2/bin/ffmpeg", "/b", "/c", "/d"]
    cell = links.finding(f, paths)
    assert cell == (
        "`/opt/homebrew/Cellar/ffmpeg/9.0.2/bin/ffmpeg` `/b` `/c` +1 more "
        "[DefectDojo](https://vf.example.ts.net:8280/simple_search?query=CVE-2026-125181) "
        "[Dependency-Track](https://vf.example.ts.net:8181/components/c-uuid)"
    )
    html_cell = rp._inline(cell)
    assert (
        '<a href="https://vf.example.ts.net:8280/simple_search?query=CVE-2026-125181">DefectDojo</a>'
        in html_cell
    )
    assert '<a href="https://vf.example.ts.net:8181/components/c-uuid">Dependency-Track</a>' in html_cell
    assert "<a " not in rp._inline("[x](javascript:alert(1))")  # only http(s) becomes a link
    # the findings table: a Where column, paths only for listed rows
    asked: list[str] = []

    def on_disk(uuid: str) -> list[str]:
        asked.append(uuid)
        return ["/opt/homebrew/bin/ffmpeg"]

    sec = rp.findings_section({}, {f.key: f}, set(), weekly=False, links=links, paths=on_disk)
    table = sec.blocks[1]
    assert isinstance(table, rp.Table) and table.header[-1] == "Where"
    assert table.rows[0][-1].startswith("`/opt/homebrew/bin/ffmpeg` [DefectDojo](") and asked == [
        "c-uuid"
    ]
    plain = rp.findings_section({}, {f.key: f}, set(), weekly=False)
    assert isinstance(plain.blocks[1], rp.Table) and plain.blocks[1].header[-1] == "Projects"
    # the DT UI: the API's host with the UI port, unless set
    monkeypatch.setenv("DT_PUBLIC_API_URL", "https://vf.example.ts.net:8180")
    monkeypatch.setenv("DT_UI_PORT", "8181")
    monkeypatch.delenv("DT_PUBLIC_UI_URL", raising=False)
    assert _dt_ui_url() == "https://vf.example.ts.net:8181"
    monkeypatch.setenv("DT_PUBLIC_UI_URL", "https://dt.example")
    assert _dt_ui_url() == "https://dt.example"


def test_report_machines_and_updates_sections(tmp_path, inv):
    from vulnflow.report import Items, Para, Table, machines_section, updates_section
    from vulnflow.upstreams import COMPONENTS, Release, Status

    mf = tmp_path / "machines.toml"
    mf.write_text(
        '[groups.servers]\nhosts = ["web01", "db01", "new01"]\n'
        '[hosts.web01]\nteam = "sysadm"\nscans = ["system"]\n'
        '[hosts.db01]\nteam = "sysadm"\nscans = ["system"]\n'
        '[hosts.new01]\nteam = "sysadm"\nscans = ["system"]\n'
    )
    machines = load_machines(mf, inv.teams)
    now = 1_800_000_000.0
    pushes = {"host:web01": now - 3600, "host:db01": now - 5 * 86400}
    sec = machines_section(machines, pushes, 2, now=now)
    assert sec.notable
    assert sec.blocks == [
        Table(
            ["Host", "Team", "Last push"],
            [["`db01`", "sysadm", "5.0 days ago"], ["`new01`", "sysadm", "never"]],
        )
    ]

    from datetime import UTC, datetime

    dojo, opencve = COMPONENTS[0], COMPONENTS[1]
    rel = Release("3.5.300", datetime(2026, 11, 24, tzinfo=UTC))
    statuses = [
        Status(dojo, "3.5.201", "3.5.201", rel, None),
        Status(opencve, "v3.1.0", "v3.1.0", None, None),
    ]
    daily = updates_section(statuses, everything=False)
    assert daily.notable
    assert daily.blocks[0] == Para("**DefectDojo**: running 3.5.201, pinned 3.5.201")
    assert isinstance(daily.blocks[1], Items) and daily.blocks[1].items[0].startswith(
        "UPDATE 3.5.300 released"
    )
    assert "OpenCVE" not in daily.text()
    weekly = updates_section(statuses, everything=True)
    assert Para("**OpenCVE**: running v3.1.0, pinned v3.1.0") in weekly.blocks
    calm = updates_section(statuses[1:], everything=False)
    assert (calm.notable, calm.blocks) == (False, [Para("Nothing to do.")])


def test_report_markdown_html_and_mime_render_the_same_sections():
    from datetime import UTC, datetime
    from email import message_from_string, policy

    from vulnflow.report import (
        Items,
        Para,
        Section,
        Table,
        error_section,
        mime_message,
        render_html,
        render_markdown,
    )

    now = datetime(2026, 11, 25, 6, 30, tzinfo=UTC)
    sections = [
        Section(
            "Findings <new>",
            [
                Para("**2** new"),
                Table(["CVE", "Component"], [["`CVE-1`", "a|b <script>"], ["`CVE-2`", ""]]),
                Items(["READY 3.5.300 is pinned"]),
            ],
            notable=True,
        ),
        error_section("Hosts", "Dependency-Track: refused"),
    ]
    md = render_markdown("daily", sections, now)
    assert md.startswith(
        "# vulnflow daily report, 2026-11-25 06:30 UTC\n\n## Findings <new>\n\n**2** new\n"
    )
    assert "| CVE | Component |\n| --- | --- |\n| `CVE-1` | a\\|b <script> |\n| `CVE-2` |   |" in md
    assert "- READY 3.5.300 is pinned" in md and "## Hosts (ERROR)" in md

    page = render_html("daily", sections, now)
    assert "<script>" not in page and "&lt;script&gt;" in page
    assert "Findings &lt;new&gt;" in page and "<strong>2</strong> new" in page
    assert ">CVE-1</code>" in page and "<li>READY 3.5.300 is pinned</li>" in page

    msg = mime_message("daily", sections, "ops@example.org", "vulnflow", now)
    parsed = message_from_string(msg.as_string(), policy=policy.default)
    assert parsed["To"] == "ops@example.org"
    assert parsed["Subject"] == "vulnflow daily report (vulnflow): errors"
    assert parsed.get_content_type() == "multipart/alternative"
    plain = parsed.get_body(preferencelist=("plain",))
    rich = parsed.get_body(preferencelist=("html",))
    assert plain is not None and rich is not None
    assert plain.get_content() == md
    assert rich.get_content() == page


def test_report_command_saves_state_and_daily_is_quiet_without_news(tmp_path, monkeypatch, capsys):
    import vulnflow.__main__ as vf
    import vulnflow.upstreams as up

    fake = _report_portfolio()
    monkeypatch.setattr(
        vf, "DependencyTrack", lambda url, key: DependencyTrack(url, key, transport=fake)
    )
    monkeypatch.setattr(up, "check", lambda root, env_file: [])
    env_file = tmp_path / ".env"
    env_file.write_text(f"DT_API_KEY={secrets.token_hex(8)}\nDT_URL=http://dt\nVULNFLOW_ENRICH_KEV=0\n")
    alerts = tmp_path / "alerts.jsonl"
    alerts.write_text("")
    args = [
        "--env-file", str(env_file),
        "--inventory", str(INV),
        "--machines", str(tmp_path / "none.toml"),
        "--data-dir", str(tmp_path / "data"),
        "report",
    ]  # fmt: skip
    assert vf.main([*args, "daily", "--alerts", str(alerts), "--quiet"]) == 0
    assert capsys.readouterr().out == ""  # first run: baseline only
    state_file = tmp_path / "data" / "report-state.json"
    assert oct(state_file.stat().st_mode & 0o777) == "0o600"
    state = json.loads(state_file.read_text())
    assert len(state["daily"]["findings"]) == 3 and "weekly" not in state
    assert set(state["cadence"]) == {"since", "fixes", "kev_open", "kev_closed"}  # #209

    assert vf.main([*args, "daily", "--alerts", str(alerts), "--quiet"]) == 0
    assert capsys.readouterr().out == ""  # nothing new

    fake.findings["p1"].append(_dt_finding("sudo", "1.9", "CVE-2026-0006", "CRITICAL"))
    assert vf.main([*args, "daily", "--alerts", str(alerts), "--quiet", "--no-save"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("# vulnflow daily report, ")
    assert "## Dependency-Track findings\n\n**1** new, **0** resolved" in out
    assert "`CVE-2026-0006`" in out
    assert len(json.loads(state_file.read_text())["daily"]["findings"]) == 3  # --no-save

    # --mime: a whole message for sendmail -t, subject says action is needed
    assert vf.main([*args, "daily", "--alerts", str(alerts), "--no-save", "--mime"]) == 2
    capsys.readouterr()
    assert (
        vf.main([*args, "daily", "--alerts", str(alerts), "--quiet", "--mime", "--to", "a@example.org"])
        == 0
    )
    mail = capsys.readouterr().out
    assert "To: a@example.org\n" in mail and "Subject: vulnflow daily report (" in mail
    assert ": action needed" in mail and "multipart/alternative" in mail

    # a missing alert log (receiver down) is an error in the report, exit 1
    assert vf.main([*args, "weekly", "--alerts", str(tmp_path / "gone.jsonl")]) == 1
    out = capsys.readouterr().out
    assert "## OpenCVE alerts (ERROR)" in out and "baseline of 4 open findings" in out
    # needs action comes first; the weekly adds the whole fixes list and patch speed (#209)
    titles = [x for x in out.splitlines() if x.startswith("## ")]
    found = titles.index("## Dependency-Track findings")
    assert titles[found - 2 : found] == ["## Needs action", "## Fixes"]
    assert "## Patch speed" in titles[found:]
    assert "## Post-quantum readiness of crypto libraries" in titles  # weekly only (#226)
    assert "Post-quantum" not in "".join(t for t in titles if "ERROR" in t)


# ---- local chat (Mattermost) ---------------------------------------------------------------


class FakeMattermost:
    """Stateful fake of the Mattermost v4 endpoints bootstrap_mattermost uses (v12.1.0:
    first signup allowed while open signup is off, later ones 403; Token header on login)."""

    def __init__(self) -> None:
        self.users: dict[str, dict] = {}
        self.teams: dict[str, dict] = {}
        self.channels: dict[str, dict] = {}
        self.hooks: dict[str, dict] = {}
        self.calls: list[tuple[str, str]] = []
        self.n = 0

    def _id(self) -> str:
        self.n += 1
        return f"id{self.n:024d}"

    def __call__(self, method, url, headers, body, timeout):
        from urllib.parse import parse_qs, urlsplit

        u = urlsplit(url)
        assert u.netloc == "localhost:8065", url
        path, q = u.path.removeprefix("/api/v4/"), {k: v[0] for k, v in parse_qs(u.query).items()}
        self.calls.append((method, path))
        data = json.loads(body) if body else {}

        def ok(obj, status=200, hdrs=None):
            return Response(status, json.dumps(obj).encode(), hdrs or {})

        if path == "system/ping":
            return ok({"status": "OK"})
        if path == "users/login":
            user = self.users.get(data["login_id"])
            if not user or user["password"] != data["password"]:
                return ok({"id": "api.user.login.invalid_credentials"}, 401)
            return ok({"id": user["id"]}, hdrs={"Token": f"session-{user['id']}"})
        if path == "users" and method == "POST":
            if self.users:
                return ok({"id": "api.user.create_user.no_open_server"}, 403)
            assert data["email"] == data["email"].lower() and "@" in data["email"]
            self.users[data["username"]] = {
                **data,
                "id": self._id(),
                "roles": "system_admin system_user",
            }
            return ok({"id": self.users[data["username"]]["id"]}, 201)
        session = headers.get("Authorization", "").removeprefix("Bearer ")
        assert any(session == f"session-{x['id']}" for x in self.users.values()), path
        if path.startswith("teams/name/"):
            t = next((t for t in self.teams.values() if t["name"] == path.rsplit("/", 1)[1]), None)
            return ok(t) if t else ok({}, 404)
        if path == "teams" and method == "POST":
            tid = self._id()
            self.teams[tid] = {**data, "id": tid}
            return ok(self.teams[tid], 201)
        if "/channels/name/" in path:
            tid, name = path.split("/")[1], path.rsplit("/", 1)[1]
            c = next(
                (c for c in self.channels.values() if (c["team_id"], c["name"]) == (tid, name)), None
            )
            return ok(c) if c else ok({}, 404)
        if path == "channels" and method == "POST":
            cid = self._id()
            self.channels[cid] = {**data, "id": cid}
            return ok(self.channels[cid], 201)
        if path == "hooks/incoming" and method == "GET":
            return ok(
                [
                    h
                    for h in self.hooks.values()
                    if self.channels[h["channel_id"]]["team_id"] == q["team_id"]
                ]
            )
        if path == "hooks/incoming" and method == "POST":
            hid = self._id()
            self.hooks[hid] = {**data, "id": hid}
            return ok(self.hooks[hid], 201)
        raise AssertionError(f"unexpected {method} {url}")


def test_bootstrap_mattermost_creates_admin_team_channel_hook_and_reruns_cleanly():
    from vulnflow.bootstrap import BootstrapError, bootstrap_mattermost

    mm = FakeMattermost()
    pw = secrets.token_hex(12)
    (url,) = bootstrap_mattermost(
        "http://localhost:8065", admin_user="admin", admin_password=pw, transport=mm
    ).values()
    (hook_id,) = mm.hooks
    assert url == f"http://mattermost:8065/hooks/{hook_id}"
    assert mm.users["admin"]["email"] == "admin@vulnflow.invalid"
    (team,) = mm.teams.values()
    assert (team["name"], team["type"]) == ("vulnflow", "I")
    (chan,) = mm.channels.values()
    assert (chan["name"], chan["type"], chan["team_id"]) == ("alerts", "O", team["id"])
    assert mm.hooks[hook_id]["display_name"] == "vulnflow"

    # rerun: logs in, finds everything, creates nothing, same URL
    mm.calls.clear()
    assert bootstrap_mattermost(
        "http://localhost:8065", admin_user="admin", admin_password=pw, transport=mm
    ) == {"alerts": url}
    assert [c for c in mm.calls if c[0] == "POST"] == [("POST", "users/login")]

    # the SOC channel: alerts is kept, soc gets its own channel and hook; a rerun is a no-op
    both = bootstrap_mattermost(
        "http://localhost:8065",
        admin_user="admin",
        admin_password=pw,
        channels=("alerts", "soc"),
        transport=mm,
    )
    assert both["alerts"] == url and both["soc"] != url and len(mm.hooks) == 2
    soc = next(c for c in mm.channels.values() if c["name"] == "soc")
    assert soc["display_name"] == "SOC"
    soc_hook = next(h for h in mm.hooks.values() if h["channel_id"] == soc["id"])
    assert both["soc"] == f"http://mattermost:8065/hooks/{soc_hook['id']}"
    mm.calls.clear()
    again = bootstrap_mattermost(
        "http://localhost:8065",
        admin_user="admin",
        admin_password=pw,
        channels=("alerts", "soc"),
        transport=mm,
    )
    assert again == both
    assert [c for c in mm.calls if c[0] == "POST"] == [("POST", "users/login")]

    # someone else's install: the admin exists with another password, signup is closed
    with pytest.raises(BootstrapError, match=r"put the real password in \.env"):
        bootstrap_mattermost(
            "http://localhost:8065",
            admin_user="admin",
            admin_password=secrets.token_hex(12),
            transport=mm,
        )


# ---- tui ------------------------------------------------------------------------------------


class FakeScreen:
    """Enough of a curses window for vulnflow.tui: records what is drawn, plays keys."""

    def __init__(self, keys: list[int | str], size: tuple[int, int] = (20, 120)):
        self.keys = [ord(k) if isinstance(k, str) else k for k in keys]
        self.size = size
        self.lines: dict[int, str] = {}

    def addnstr(self, y, x, s, n, attr=0):
        self.lines[y] = s[:n]

    def getmaxyx(self):
        return self.size

    def erase(self):
        self.lines = {}

    def refresh(self):
        pass

    def getch(self):
        assert self.keys, "the UI asked for more keys than the test gave"
        return self.keys.pop(0)

    def text(self) -> str:
        return "\n".join(self.lines[k] for k in sorted(self.lines))


def _typed(s: str) -> list[int | str]:
    return [*s, 10]


def test_tui_filters_and_decision_rules(inv):
    from datetime import date

    from vulnflow import tui

    dt = DependencyTrack("http://dt", "k", transport=_report_portfolio())
    rows = tui.load_findings(inv, dt, {"CVE-2026-0004"}, [])
    # KEV first, then severity
    assert [r.vuln_id for r in rows] == ["CVE-2026-0004", "CVE-2026-0001", "CVE-2026-0002"]
    assert (
        rows[0].kev and rows[0].component_uuid == "c-grafana" and rows[0].vuln_uuid == "v-CVE-2026-0004"
    )
    assert [r.vuln_id for r in tui.filter_rows(rows, team="sysadm")] == [
        "CVE-2026-0001",
        "CVE-2026-0002",
    ]
    assert [r.vuln_id for r in tui.filter_rows(rows, min_sev="HIGH")] == ["CVE-2026-0001"]
    assert [r.vuln_id for r in tui.filter_rows(rows, text="CURL")] == ["CVE-2026-0002"]
    assert tui.finding_line(rows[0], 200).startswith("  P1 MEDI KEV CVE-2026-0004")
    assert [r.vuln_id for r in tui.filter_rows(rows, max_tier=1)] == ["CVE-2026-0004"]

    today = date(2026, 11, 25)
    ok = tui.Decision(
        "EXPLOITABLE", "no fix upstream", response="WILL_NOT_FIX", review_by=date(2027, 3, 1)
    )
    assert ok.problems(today) == []
    assert tui.Decision("EXPLOITABLE", "x", response="WILL_NOT_FIX").problems(today) == [
        "an accepted risk needs a review date"
    ]
    assert tui.Decision("FALSE_POSITIVE", " ").problems(today) == ["a reason is required"]
    assert (
        "must be in the future" in tui.Decision("NOT_AFFECTED", "x", review_by=today).problems(today)[0]
    )
    item = tui.ignore_item(rows[1], ok, today)
    assert item.comment == "no fix upstream; review by 2027-03-01; reviewed 2026-11-25 via vulnflow tui"


def test_tui_marks_a_finding_false_positive_with_confirmation(inv, tmp_path):
    from datetime import date

    from vulnflow import tui
    from vulnflow.net import Http

    fake = _report_portfolio()
    dt = DependencyTrack("http://dt", "k", transport=fake)
    ledger = tmp_path / "ignored.jsonl"
    writer = tui.make_writer(
        lambda: Http("http://dt", transport=fake), ledger, lambda: date(2026, 11, 25)
    )
    app = tui.App(
        tui.Sources(
            findings=lambda: (tui.load_findings(inv, dt, set(), []), []),
            alerts=lambda: [],
            hosts=lambda w: [],
            updates=lambda: [],
            details=lambda r: tui.finding_details(r, None),
            write=writer,
        ),
        max_tier=0,  # every tier: not about the default filter
        today=date(2026, 11, 25),
    )
    app.reload()
    assert app.status == "3 open findings"

    # filter to curl, cancel once at the confirmation, then mark it False Positive
    scr = FakeScreen(["/", *_typed("curl"), "m", "2", *_typed("other curl"), 10, "n"])
    for _ in range(2):
        app.draw(scr)
        assert app.handle(scr, scr.getch())
    assert app.status == "cancelled, nothing written" and not ledger.exists()

    scr = FakeScreen(["m", "2", *_typed("libcurl is not linked"), 10, "y"])
    app.draw(scr)
    assert app.handle(scr, scr.getch())
    assert app.status == "1 written, 0 already FALSE_POSITIVE"
    # DT's dashboard catches up now, not at its next daily recalculation
    assert [p for _, p in fake.calls if p.startswith("api/v1/metrics/")] == [
        "api/v1/metrics/project/p1/refresh",
        "api/v1/metrics/portfolio/refresh",
    ]
    ((key, analysis),) = fake.analyses.items()
    assert key == ("p1", "c-curl", "v-CVE-2026-0002")
    assert analysis["analysisState"] == "FALSE_POSITIVE" and analysis["isSuppressed"] is True
    assert analysis["analysisComments"][0]["comment"] == (
        "libcurl is not linked; reviewed 2026-11-25 via vulnflow tui"
    )
    assert json.loads(ledger.read_text())["vuln_id"] == "CVE-2026-0002"  # unignore can undo it
    assert [r.vuln_id for r in app.rows] == ["CVE-2026-0001", "CVE-2026-0004"]

    # an accepted risk without a review date is refused before anything is asked to confirm
    app.text = ""
    scr = FakeScreen(["m", "3", *_typed("later"), 10])
    app.draw(scr)
    app.handle(scr, scr.getch())
    assert app.status == "not written: an accepted risk needs a review date"
    assert len(fake.analyses) == 1

    # read-only without DT_ADMIN_PASSWORD
    app.src.write = None
    scr = FakeScreen(["m"])
    app.handle(scr, scr.getch())
    assert app.status.startswith("read-only")


def test_tui_groups_findings_by_component_version(tmp_path):
    """#188: `g` shows one line per component version; Enter opens it, `m` marks all of
    it with one decision, `R` shows a [triage.*] rule for the start page."""
    from datetime import date

    from vulnflow import tui

    def row(comp, ver, vid, where, tier=3, kev=False):
        return tui.FindingRow(
            team="sysadm", project=where, project_version="13", project_uuid=where,
            component=comp, version=ver, component_uuid=f"{where}-{comp}-{ver}", vuln_id=vid,
            vuln_uuid=vid, severity="HIGH", tier=tier, kev=kev,
        )  # fmt: skip

    rows = [
        row("libssh2", "1.11.1", "CVE-2026-1", "host:a"),
        row("libssh2", "1.11.1", "CVE-2026-2", "host:a"),
        row("libssh2", "1.11.1", "CVE-2026-1", "host:b"),
        row("openssl", "3.5.9", "CVE-2026-7", "host:a", tier=1),
        row("LibSSH2", "1.11.0", "CVE-2026-1", "host:c"),  # another version: its own group
    ]
    written: list[tuple[list[str], str]] = []

    def write(targets, d):
        written.append(([f"{r.where} {r.vuln_id}" for r in targets], d.state))
        return f"{len(targets)} written", {r.key for r in targets}

    app = tui.App(
        tui.Sources(
            findings=lambda: (list(rows), []),
            alerts=lambda: [],
            hosts=lambda w: [],
            updates=lambda: [],
            details=lambda r: [r.vuln_id],
            write=write,
        ),
        max_tier=0,  # every tier: not about the default filter
        today=date(2026, 12, 1),
    )
    app.reload()
    scr = FakeScreen(["g"])
    app.handle(scr, scr.getch())
    app.draw(scr)
    lines = scr.text().splitlines()
    assert lines[1].startswith("3 groups (5 findings)")
    assert lines[2].startswith("  P1        1 finding(s)   1 vuln(s)   1 place(s)  openssl 3.5.9")
    assert "3 finding(s)   2 vuln(s)   2 place(s)  libssh2 1.11.1  [host:a@13, host:b@13]" in lines[3]
    assert "m mark the group" in lines[-1]

    # j to libssh2, Enter: its findings as a list; g back lands on the same group
    for k in ("j", 10):
        app.handle(scr, ord(k) if isinstance(k, str) else k)
    app.draw(scr)
    assert scr.text().splitlines()[1].startswith("group libssh2 1.11.1 (g: back)   3 shown")
    assert [(r.where, r.vuln_id) for r in app.visible()] == [
        ("host:a@13", "CVE-2026-1"),
        ("host:a@13", "CVE-2026-2"),
        ("host:b@13", "CVE-2026-1"),
    ]
    app.handle(scr, ord("g"))
    g = app.current_group()
    assert app.showing_groups and g is not None and g.key == ("libssh2", "1.11.1")

    # R: a rule with the group's vulnerabilities, version and projects
    scr = FakeScreen(["q"])
    app.handle(scr, ord("R"))
    shown = scr.text()
    assert "[triage.libssh2-1-11-1]" in shown
    assert 'vulnerabilities = ["CVE-2026-1", "CVE-2026-2"]' in shown
    assert 'versions = ["1.11.1"]' in shown and 'projects = ["host:a", "host:b"]' in shown
    assert "review_by = 2027-06-01" in shown

    # m on the group: one decision for all three, confirmed once
    scr = FakeScreen(["2", *_typed("Homebrew backports the fixes"), 10, "y"])
    app.handle(scr, ord("m"))
    assert written == [
        (["host:a@13 CVE-2026-1", "host:b@13 CVE-2026-1", "host:a@13 CVE-2026-2"], "FALSE_POSITIVE")
    ]
    assert [g.key for g in app.visible_groups()] == [("openssl", "3.5.9"), ("libssh2", "1.11.0")]

    # filters apply to the groups; g leaves group mode
    app.text = "openssl"
    assert [g.key for g in app.visible_groups()] == [("openssl", "3.5.9")]
    app.handle(scr, ord("g"))
    assert not app.showing_groups and app.current().component == "openssl"


def test_tui_marks_from_the_details_view(inv, tmp_path):
    """`m` works in a finding's details too: after reading it, mark it there; once written
    the next finding is shown, a cancel stays on the same one."""
    from datetime import date

    from vulnflow import tui
    from vulnflow.net import Http

    fake = _report_portfolio()
    dt = DependencyTrack("http://dt", "k", transport=fake)
    ledger = tmp_path / "ignored.jsonl"
    shown: list[str] = []

    def details(r):
        shown.append(r.vuln_id)
        return [r.vuln_id]

    app = tui.App(
        tui.Sources(
            findings=lambda: (tui.load_findings(inv, dt, set(), []), []),
            alerts=lambda: [],
            hosts=lambda w: [],
            updates=lambda: [],
            details=details,
            write=tui.make_writer(
                lambda: Http("http://dt", transport=fake), ledger, lambda: date(2026, 12, 1)
            ),
        ),
        max_tier=0,  # every tier: not about the default filter
        today=date(2026, 12, 1),
    )
    app.reload()
    first, second = (r.vuln_id for r in app.visible()[:2])
    # Enter; m, cancel at the confirmation (same finding again); m, write; then close
    keys = [10, "m", "2", *_typed("x"), 10, "n", "m", "2", *_typed("not linked"), 10, "y", "q"]
    scr = FakeScreen(keys)
    app.draw(scr)
    assert app.handle(scr, scr.getch())
    assert shown == [first, first, second]
    assert "J/K next/prev, m mark, q/Enter close" in scr.text()  # the details' help line
    assert [k[2] for k in fake.analyses] == [f"v-{first}"]
    cur = app.current()
    assert first not in [r.vuln_id for r in app.rows] and cur is not None and cur.vuln_id == second

    # read-only: `m` isn't offered in the details and does nothing there
    app.src.write = None
    scr = FakeScreen([10, "m", "q"])
    app.handle(scr, scr.getch())
    assert "m mark" not in scr.text() and len(fake.analyses) == 1


def test_tui_details_step_with_J_and_K(inv):
    from datetime import date

    from vulnflow import tui

    dt = DependencyTrack("http://dt", "k", transport=_report_portfolio())
    shown: list[str] = []

    def details(r):
        shown.append(r.vuln_id)
        return tui.finding_details(r, None)

    app = tui.App(
        tui.Sources(
            findings=lambda: (tui.load_findings(inv, dt, {"CVE-2026-0004"}, []), []),
            alerts=lambda: [],
            hosts=lambda w: [],
            updates=lambda: [],
            details=details,
            write=None,
        ),
        max_tier=0,  # every tier: not about the default filter
        today=date(2026, 11, 25),
    )
    app.reload()
    # open the first finding, J twice (the last J is the end of the list: stays), K back, close
    scr = FakeScreen([10, "J", "J", "J", "K", "q"])
    app.draw(scr)
    assert app.handle(scr, scr.getch())
    assert shown == [
        "CVE-2026-0004",
        "CVE-2026-0001",
        "CVE-2026-0002",
        "CVE-2026-0002",
        "CVE-2026-0001",
    ]
    assert app.pos == 1  # the list cursor follows, so closing leaves it on the last viewed one


def test_tui_details_say_whether_a_fix_exists(tmp_path):
    """The Fix line: the Debian tracker's verdict for deb packages, DT's fixed versions
    otherwise; nothing sent outside (the tracker is the cached file)."""
    from vulnflow import tui
    from vulnflow.debian import DebianTracker

    def row(purl, version, vuln_id, source="OSV", comp="libxml2"):
        return tui.FindingRow(
            team="dev", project="container:web", project_version="latest", project_uuid="p",
            component=comp, version=version, component_uuid="c", vuln_id=vuln_id, vuln_uuid="v",
            severity="HIGH", source=source, purl=purl,
        )  # fmt: skip

    deb = "pkg:deb/debian/libxml2@{}?arch=amd64&distro=debian-13.8"
    ver = "2.12.7+dfsg+really2.9.14-2.1+deb13u3"

    def rel(**kw):
        return {"releases": {"trixie": kw}}

    fix_u4, fix_u1 = (f"2.12.7+dfsg+really2.9.14-2.1+deb13u{n}" for n in (4, 1))
    point = "Minor issue; will be fixed via point release"
    doc = {
        "libxml2": {
            "CVE-2026-1": rel(
                status="open", urgency="not yet assigned", nodsa=point, next_point_update=True
            ),
            "CVE-2026-2": rel(status="resolved", urgency="medium", fixed_version=fix_u4),
            "CVE-2026-3": rel(status="resolved", urgency="low", fixed_version=fix_u1),
        }
    }
    t = FakeTransport({"GET /tracker/data/json": doc})
    tracker = DebianTracker(tmp_path, transport=t, ttl_seconds=10**9, min_packages=0)

    def fix(r, dt=None):
        return tui.fix_lines(r, dt, tracker)

    assert fix(row(deb.format(ver), ver, "DEBIAN-CVE-2026-1")) == [
        "Fix:        none yet: open in Debian trixie, source package libxml2, urgency not yet assigned",
        "            Debian: fix queued for the next point release; no DSA: Minor issue; will be fixed "
        "via point release",
    ]
    assert fix(row(deb.format(ver), ver, "CVE-2026-2"))[0] == (
        "Fix:        update to 2.12.7+dfsg+really2.9.14-2.1+deb13u4 or newer (Debian trixie, "
        f"source package libxml2); installed {ver}"
    )
    assert fix(row(deb.format(ver), ver, "CVE-2026-3"))[0].startswith(
        "Fix:        none needed: already fixed in 2.12.7+dfsg+really2.9.14-2.1+deb13u1"
    )
    assert fix(row(deb.format(ver), ver, "CVE-2026-9"))[0] == (
        "Fix:        unknown (no Debian tracker entry for CVE-2026-9 in trixie)"
    )
    assert len(t.calls) == 1  # downloaded once (no copy yet), then the cached index

    # an old copy: refreshed; a failed refresh falls back to it, and the line says how old
    old = time.time() - 9 * 86400
    os.utime(tracker.path, (old, old))
    gone = FakeTransport({"GET /tracker/data/json": Response(404, b"", {})})
    down = DebianTracker(tmp_path, transport=gone, min_packages=0)
    lines = tui.fix_lines(row(deb.format(ver), ver, "CVE-2026-9"), None, down)
    assert lines == [
        "Fix:        unknown (no Debian tracker entry for CVE-2026-9 in trixie)",
        "            (tracker data is 9 days old)",
    ]

    # not Debian: DT's fixed versions, and the one for the installed branch
    def vuln(m, url, h, b):
        if "GHSA-1" in url:
            return Response(200, json.dumps({"patchedVersions": "5.29.0, 6.23.0, 7.4.0"}).encode(), {})
        return Response(200, json.dumps({"vulnId": "CVE-2026-5"}).encode(), {})

    dt = DependencyTrack("http://dt", "k", transport=FakeTransport({"GET /api/v1/vulnerability/": vuln}))
    npm = row("pkg:npm/undici@6.21.0", "6.21.0", "GHSA-1", source="GITHUB", comp="undici")
    assert fix(npm, dt) == [
        "Fix:        fixed in 5.29.0, 6.23.0, 7.4.0",
        "            for 6.21.0: update to 6.23.0",
    ]
    nvd = row("pkg:generic/libssh2@1.11.1", "1.11.1", "CVE-2026-5", source="NVD", comp="libssh2")
    assert fix(nvd, dt) == [
        "Fix:        unknown: NVD records no fixed version (NVD never does)",
        "            `python3 -m vulnflow patches --osv` asks OSV",
    ]
    # the details show it right after the tier
    details = tui.finding_details(npm, None, fix=lambda r: fix(r, dt))
    assert details[5:7] == [
        "Fix:        fixed in 5.29.0, 6.23.0, 7.4.0",
        "            for 6.21.0: update to 6.23.0",
    ]


def test_tui_alerts_filter_select_and_details():
    from vulnflow import tui

    def alert(day: str, cve: str, team: str, tier: int, **kw: Any) -> str:
        names = {1: "P1 Act", 2: "P2 Attend", 3: "P3 Track", 4: "P4 Watch"}
        a = {"received_at": f"2026-11-{day}T10:00:00Z", "cve": cve, "team": team}
        return json.dumps(a | {"tier": tier, "tier_name": names[tier], "project": team} | kw)

    log = [
        alert(
            "20",
            "CVE-2026-0001",
            "network",
            1,
            kev=True,
            reasons=["in CISA KEV"],
            cvss31=9.8,
            epss=0.94,
            epss_percentile=0.99,
            sightings={"exploited": 3},
            event_types=["kev_added"],
            description="FortiOS   heap overflow",
        ),
        alert("21", "CVE-2026-0002", "virt", 2, epss=0.2, description="vCenter RCE"),
        alert("22", "CVE-2026-0003", "network", 3, description="IOS XE web UI"),
        alert("23", "CVE-2026-0004", "unrouted", 4),
        "not json",
    ]
    notes, rows = tui.parse_alerts(log)
    assert notes == [] and [r.cve[-1] for r in rows] == ["4", "3", "2", "1"]  # newest first
    assert [r.cve[-1] for r in tui.filter_alerts(rows, team="network")] == ["3", "1"]
    assert [r.cve[-1] for r in tui.filter_alerts(rows, max_tier=2)] == ["2", "1"]
    assert [r.cve[-1] for r in tui.filter_alerts(rows, kev_only=True)] == ["1"]
    assert [r.cve[-1] for r in tui.filter_alerts(rows, text="vcenter")] == ["2"]

    shown: list[list[str]] = []

    def pager(scr, title, lines, confirm=False, extra=None):
        shown.append(lines)
        return scr.getch()

    app = tui.App(
        tui.Sources(
            findings=lambda: ([], []),
            alerts=lambda: log,
            hosts=lambda w: [],
            updates=lambda: [],
            details=lambda r: [],
            write=None,
            opencve_url="https://opencve.example/",
        )
    )
    # Alerts tab, tier filter to P1-P2 (all -> P1 -> P1-P2), move down, open, J, J (end), close
    scr = FakeScreen(["2", "p", "p", "j", 10, "K", "J", "J", "q", "q"])
    orig, tui.pager = tui.pager, pager
    try:
        for _ in range(4):
            assert app.handle(scr, scr.getch())
            app.draw(scr)
        assert "2 of 4 alerts shown" in scr.lines[1] and "tier=<=P2" in scr.lines[1]
        cur = app.current_alert()
        assert cur is not None and cur.cve == "CVE-2026-0001"
        assert app.handle(scr, scr.getch())  # Enter
    finally:
        tui.pager = orig
    # first view is CVE-1 (pos 1); K goes to CVE-2, J back to CVE-1, J stays at the end, q
    teams = [next(x for x in lines if x.startswith("Team:")).split()[1] for lines in shown]
    assert teams == ["network", "virt", "network", "network"]
    first = shown[0]
    assert first[0] == "Tier:       P1 Act" and first[1] == "  - in CISA KEV"
    assert "EPSS:       0.9400 (percentile 0.99)" in first and "KEV:        yes, in CISA KEV" in first
    assert "Sightings:  exploited 3" in first and "Events:     kev_added" in first
    assert "OpenCVE:    https://opencve.example/cve/CVE-2026-0001" in first
    assert first[-1] == "FortiOS heap overflow"
    assert app.pos == 1
    # KEV only, then the team filter cycles through the teams seen in the log
    app.handle(scr, ord("e"))
    assert [a.cve for a in app.visible_alerts()] == ["CVE-2026-0001"]
    app.handle(scr, ord("e"))
    app.handle(scr, ord("p"))
    app.handle(scr, ord("p"))  # P1-P3 -> all
    app.handle(scr, ord("t"))
    assert app.a_team == "network" and len(app.visible_alerts()) == 2
    assert app.handle(scr, scr.getch()) is False


def test_tui_alerts_show_title_and_why_and_hide_logged_only():
    """Log lines since the receiver records title, products and notify (#90)."""
    from vulnflow import tui

    def line(day: str, cve: str, notify: str | None, title: str) -> str:
        a: dict[str, Any] = {"received_at": f"2026-11-{day}T10:00:00Z", "cve": cve, "team": "users"}
        a["project"] = "users"
        a |= {"tier": 1, "tier_name": "P1 Act", "kev": True, "title": title, "products": ["Apple Macos"]}
        if notify is not None:
            a["notify"] = notify
        return json.dumps(a)

    log = [
        line("20", "CVE-2026-0050", None, ""),  # before #90: no notify, counts as notified
        line("25", "CVE-2026-0051", "new", "Apple macOS Improper Authentication Vulnerability"),
        line("26", "CVE-2026-65400", "", "Apple macOS Screen Sharing auth bypass"),  # title churn
    ]
    _, rows = tui.parse_alerts(log)
    by = {r.cve: r for r in rows}
    assert by["CVE-2026-0050"].notified and by["CVE-2026-0051"].notified
    assert not by["CVE-2026-65400"].notified
    assert tui.alert_line(by["CVE-2026-0051"], 200).endswith(
        "P1 Act     KEV new   CVE-2026-0051      users    "
        "Apple macOS Improper Authentication Vulnerability"
    )
    assert " log   CVE-2026-65400 " in tui.alert_line(by["CVE-2026-65400"], 200)
    assert [r.cve for r in tui.filter_alerts(rows, text="screen sharing")] == ["CVE-2026-65400"]
    details = tui.alert_details(by["CVE-2026-0051"])
    assert details[0] == "Apple macOS Improper Authentication Vulnerability"
    assert "Why:        new to the project" in details and "Products:   Apple Macos" in details
    assert "Why:        not recorded" in tui.alert_details(by["CVE-2026-0050"])
    assert "Why:        logged only (not sent to chat)" in tui.alert_details(by["CVE-2026-65400"])

    app = tui.App(
        tui.Sources(
            findings=lambda: ([], []),
            alerts=lambda: log,
            hosts=lambda w: [],
            updates=lambda: [],
            details=lambda r: [],
            write=None,
        )
    )
    scr = FakeScreen(["2", "n", "q"])
    assert app.handle(scr, scr.getch())
    app.draw(scr)
    assert "2 of 3 alerts shown" in scr.lines[1] and "show=notified" in scr.lines[1]
    assert "CVE-2026-65400" not in scr.text()  # the title churn is hidden by default
    assert app.handle(scr, scr.getch())  # n: all logged changes
    app.draw(scr)
    assert "3 of 3 alerts shown" in scr.lines[1] and "CVE-2026-65400" in scr.text()
    assert app.handle(scr, scr.getch()) is False


def test_tui_tabs_alerts_hosts_and_quit(inv, tmp_path):
    from vulnflow import tui

    first = {
        "received_at": "2026-11-24T10:00:00Z",
        "cve": "CVE-1",
        "tier_name": "P2 Attend",
        "team": "dev",
    }
    second: dict[str, Any] = {
        "received_at": "2026-11-25T10:00:00Z",
        "cve": "CVE-2",
        "tier_name": "P1 Act",
    }
    second |= {"team": "sysadm", "kev": True, "epss": 0.9}
    log_lines = [json.dumps(first), json.dumps(second), "garbage"]
    lines = tui.alert_lines(log_lines, 100)
    # an older log line: no notify recorded, so no reason column and it counts as notified
    assert lines[0].startswith("2026-11-25T10:00 P1 Act     KEV       CVE-2              sysadm")
    assert lines[1].startswith("2026-11-24T10:00 P2 Attend")
    assert tui.alert_lines(tui.read_alerts(tmp_path / "gone.jsonl"), 100)[0].startswith("(cannot read")

    mf = tmp_path / "machines.toml"
    mf.write_text('[hosts.web01]\nteam = "sysadm"\nscans = ["system"]\n')
    machines = load_machines(mf, inv.teams)
    assert tui.host_lines(machines, {}, 100, 0)[0].endswith("never pushed")

    asked: list[str] = []

    def updates() -> list[str]:
        asked.append("updates")
        return ["Nothing to do."]

    app = tui.App(
        tui.Sources(
            findings=lambda: ([], ["DT down"]),
            alerts=lambda: log_lines,
            hosts=lambda w: ["host line"],
            updates=updates,
            details=lambda r: [],
            write=None,
        )
    )
    app.reload()
    assert app.status == "0 open findings; 1 error(s): DT down"
    scr = FakeScreen(["2", "4", "4", "q"])
    for want in ("CVE-2", "Nothing to do."):
        assert app.handle(scr, scr.getch())
        app.draw(scr)
        assert want in scr.text()
    assert app.handle(scr, scr.getch())
    assert asked == ["updates"]  # GitHub is asked once, when the tab is first opened
    assert app.handle(scr, scr.getch()) is False


# ---------------------------------------------------------------------- device list (step 5)
def test_device_list_csv_json_and_errors(inv, tmp_path):
    from vulnflow.config import CONTEXT_KEYS, DEVICE_COLUMNS, DEVICE_CONTEXT, load_devices

    # every context key is a column, but `vendor` (that column is the NVD vendor; always on)
    assert set(DEVICE_CONTEXT) == CONTEXT_KEYS - {"vendor"}
    assert set(DEVICE_COLUMNS) - set(DEVICE_CONTEXT) == {*DEVICE_COLUMNS[:7], "crypto"}
    devs = load_devices(ROOT / "devices.example.csv", inv.teams)  # the committed example parses
    fw = devs["fw-edge-01"]
    assert (fw.project, fw.team, fw.version) == ("net:fw-edge-01", "network", "7.4.3")
    assert fw.cpe == "cpe:2.3:o:fortinet:fortios:7.4.3:*:*:*:*:*:*:*"
    assert (fw.context.exposure, fw.context.criticality) == ("internet", "critical")
    sw = devs["sw-core-01"]  # a full CPE, version taken from it
    assert (sw.vendor, sw.product, sw.version) == ("cisco", "ios_xe", "17.9.4")
    ups = devs["ups-02"]
    assert ups.context.eol and ups.context.review == "2027-03-01"

    j = tmp_path / "d.json"
    j.write_text(
        json.dumps(
            [
                {
                    "name": "esx",
                    "team": "virt",
                    "vendor": "vmware",
                    "product": "esxi",
                    "version": "8.0.3",
                    "part": "o",
                    "eol": True,
                }
            ]
        )
    )
    (esx,) = load_devices(j, inv.teams).values()
    assert esx.cpe.startswith("cpe:2.3:o:vmware:esxi:8.0.3:") and esx.context.eol
    assert load_devices(tmp_path / "missing.csv", inv.teams) == {}

    head = "name,team,vendor,product,version,part,cpe,exposure\n"
    f = tmp_path / "d.csv"
    for bad in (
        "fw 1,network,fortinet,fortios,7.4.3,,,",  # name
        "fw,nobody,fortinet,fortios,7.4.3,,,",  # team
        "fw,network,Fortinet,fortios,7.4.3,,,",  # not an NVD name
        "fw,network,fortinet,fortios,,,,",  # no version
        "fw,network,fortinet,fortios,7.4:3,,,",  # ':' would break the CPE
        "fw,network,fortinet,fortios,7.4.3,x,,",  # part
        "fw,network,,,7.4.4,,cpe:2.3:o:fortinet:fortios:7.4.3:*:*:*:*:*:*:*,",  # version differs
        "fw,network,,,,,cpe:2.3:o:fortinet,",  # not 13 fields
        "fw,network,fortinet,fortios,7.4.3,,,everywhere",  # exposure
        "fw,network,fortinet,fortios,7.4.3,,,\nfw,network,fortinet,fortios,7.4.4,,,",  # twice
        "fw,network,fortinet,fortios,7.4.3,,,,extra",  # more cells than columns
    ):
        f.write_text(head + bad + "\n")
        with pytest.raises(SystemExit):
            load_devices(f, inv.teams)
    f.write_text("name,team,colour\nfw,network,red\n")
    with pytest.raises(SystemExit, match="unknown columns"):
        load_devices(f, inv.teams)


def test_device_sboms_upload_once_a_day_with_cpe_and_tags(inv, tmp_path):
    import base64

    from vulnflow.config import load_machines
    from vulnflow.devices import REFRESH_SECONDS, import_devices

    devices = tmp_path / "devices.csv"
    devices.write_text(
        "# comment\nname,team,vendor,product,version,exposure,criticality\n"
        "fw-edge-01,network,fortinet,fortios,7.4.3,internet,critical\n"
        "esx-03,virt,vmware,esxi,8.0.3,,\n"
    )
    machines = load_machines(tmp_path / "none.toml", inv.teams, devices)
    t = FakeTransport({"PUT /api/v1/bom": {"token": "tok"}})
    dt = DependencyTrack("http://dt", "k", transport=t)
    state = tmp_path / "device-sboms.json"

    res = import_devices(machines, inv, dt, state, now=1000.0)
    assert not res.errors and len(res.uploaded) == 2 and len(t.calls) == 2
    bodies = {json.loads(b)["projectName"]: json.loads(b) for _, _, _, b in t.calls}
    fw = bodies["net:fw-edge-01"]
    assert t.calls[0][:2] == ("PUT", "http://dt/api/v1/bom")
    assert (fw["projectVersion"], fw["autoCreate"]) == ("7.4.3", True)
    assert fw["projectTags"] == [
        {"name": "team-network"},
        {"name": "kind-net"},
        {"name": "source-devices"},
    ]
    bom = json.loads(base64.b64decode(fw["bom"]))
    assert bom["bomFormat"] == "CycloneDX" and len(bom["components"]) == 1
    (c,) = bom["components"]
    assert (c["type"], c["name"], c["version"]) == ("operating-system", "fortios", "7.4.3")
    assert c["cpe"] == "cpe:2.3:o:fortinet:fortios:7.4.3:*:*:*:*:*:*:*"

    # the same day: nothing; a new version: only that device; a day later: everything again
    assert import_devices(machines, inv, dt, state, now=2000.0).unchanged == ["esx-03", "fw-edge-01"]
    devices.write_text(devices.read_text().replace("7.4.3", "7.4.4"))
    machines = load_machines(tmp_path / "none.toml", inv.teams, devices)
    res = import_devices(machines, inv, dt, state, now=3000.0)
    assert [u.split("@")[0] for u in res.uploaded] == ["net:fw-edge-01"]
    assert json.loads(t.calls[-1][3])["projectVersion"] == "7.4.4"
    res = import_devices(machines, inv, dt, state, now=1000.0 + REFRESH_SECONDS)
    assert [u.split("@")[0] for u in res.uploaded] == ["net:esx-03"]  # fw went up at 3000
    res = import_devices(machines, inv, dt, state, now=3000.0 + REFRESH_SECONDS)
    assert [u.split("@")[0] for u in res.uploaded] == ["net:fw-edge-01"]
    # force and dry run
    n = len(t.calls)
    assert len(import_devices(machines, inv, dt, state, now=1.0e9, dry_run=True).uploaded) == 2
    assert len(t.calls) == n
    assert (
        len(import_devices(machines, inv, dt, state, now=3001.0 + REFRESH_SECONDS, force=True).uploaded)
        == 2
    )
    # a failed upload is an error and is tried again next time
    bad = DependencyTrack("http://dt", "k", transport=FakeTransport({}))
    res = import_devices(machines, inv, bad, tmp_path / "s2.json", now=1.0)
    assert len(res.errors) == 2 and not (tmp_path / "s2.json").exists()


def test_device_context_for_net_projects(inv, tmp_path):
    from vulnflow.clients import DTProject
    from vulnflow.config import load_machines
    from vulnflow.context import context_for

    devices = tmp_path / "devices.csv"
    devices.write_text(
        "name,team,vendor,product,version,exposure,criticality\n"
        "fw,network,fortinet,fortios,7.4.3,internet,critical\n"
        "sw,network,cisco,ios_xe,17.9.4,,\n"
    )
    toml = tmp_path / "machines.toml"
    toml.write_text('[projects."net:sw"]\nexposure = "internal"\n')
    m = load_machines(toml, inv.teams, devices)

    def p(name: str) -> DTProject:
        return DTProject("u", name, "1", True, ["team-network", "kind-net"])

    ctx = context_for(m, p("net:fw"))
    assert ctx is not None and (ctx.exposure, ctx.criticality) == ("internet", "critical")
    sw = context_for(m, p("net:sw"))  # machines.toml overrides the list
    assert sw is not None and sw.exposure == "internal"
    assert context_for(m, p("net:unknown")) is None


def test_vendor_flag_and_vendor_section(inv, tmp_path):
    """`vendor` in the asset context (always on for devices), its tag, and the weekly
    vendor section: open findings and the age of the oldest, kept over project versions."""
    from vulnflow import report as rp
    from vulnflow.clients import DTProject
    from vulnflow.config import AssetContext, load_devices, load_machines

    f = tmp_path / "m.toml"
    f.write_text('[projects."code:pos"]\nvendor = true\ncriticality = "high"\n')
    ctx = load_machines(f, inv.teams).projects["code:pos"]
    assert ctx.vendor and "flag-vendor" in ctx.tags()
    f.write_text('[projects."code:pos"]\nvendor = "yes"\n')
    with pytest.raises(SystemExit):
        load_machines(f, inv.teams)
    assert AssetContext(vendor=True)  # a vendor flag alone is known context
    d = tmp_path / "devices.csv"
    d.write_text("name,team,vendor,product,version\nfw,network,fortinet,fortios,7.4.3\n")
    assert load_devices(d, inv.teams)["fw"].context.vendor

    # the earliest first match over versions survives the merge in collect_findings
    fake = _report_portfolio()
    p2 = fake.findings["p2"][0]
    p2["attribution"] = {"attributedOn": 1_700_000_000_000}
    fake.projects["p4"] = {
        "uuid": "p4",
        "name": "container:grafana",
        "version": "13.3.2",
        "active": True,
        "tags": [{"name": "team-dev"}, {"name": "kind-host"}],
        "lastBomImport": 1_800_000_000_000,
    }
    later = _dt_finding("grafana", "13.3.2", "CVE-2026-0004", "MEDIUM")
    later["attribution"] = {"attributedOn": 1_790_000_000_000}
    fake.findings["p4"] = [later]
    current = rp.collect_findings(inv, DependencyTrack("http://dt", "k", transport=fake), [])
    assert current["dev|container:grafana|grafana|CVE-2026-0004"].attributed == 1_700_000_000

    now = 1_700_000_000 + 40 * 86400
    hot = rp.OpenFinding(
        "network",
        "net:fw",
        "7.4.3",
        "fortios",
        "7.4.3",
        "CVE-1",
        "HIGH",
        tier=2,
        attributed=now - 10 * 86400,
    )
    old = rp.OpenFinding(
        "network",
        "net:fw",
        "7.4.3",
        "fortios",
        "7.4.3",
        "CVE-2",
        "MEDIUM",
        tier=3,
        attributed=now - 30 * 86400,
    )
    current |= {hot.key: hot, old.key: old}

    def dp(name: str) -> DTProject:
        return DTProject(f"u-{name}", name, "1", True, [])

    vendors = [
        ("network", dp("net:quiet"), AssetContext(vendor=True)),
        ("network", dp("net:fw"), AssetContext(vendor=True)),
        ("dev", dp("container:grafana"), AssetContext(vendor=True)),
    ]
    sec = rp.vendor_section(vendors, current, now)
    para, table = sec.blocks
    assert isinstance(para, rp.Para) and "**3** vendor system(s), **2** with open findings" in para.text
    assert isinstance(table, rp.Table)
    assert table.header == ["Project", "Team", "Open P1/P2", "Open", "Oldest open"]
    assert table.rows == [
        ["`net:fw@1`", "network", "1", "2", "30 days (`CVE-2`)"],
        ["`container:grafana@1`", "dev", "0", "1", "40 days (`CVE-2026-0004`)"],
        ["`net:quiet@1`", "network", "0", "0", "-"],
    ]
    assert "No project" in rp.vendor_section([], current, now).text()


def test_chat_hooks_reach_mattermost_from_the_host_network(monkeypatch):
    from vulnflow.receiver import MM_HOOK_BASE, chat_sender, reachable_hook

    hook = f"{MM_HOOK_BASE}/hooks/abc123"
    monkeypatch.delenv("VULNFLOW_CHAT_HOOK_BASE", raising=False)
    assert reachable_hook(hook) == hook  # the receiver, on the chat network
    monkeypatch.setenv("VULNFLOW_CHAT_HOOK_BASE", "http://127.0.0.1:8065/")
    assert reachable_hook(hook) == "http://127.0.0.1:8065/hooks/abc123"
    other = "https://chat.example.org/hooks/x"
    assert reachable_hook(other) == other  # an outside webhook is left alone
    assert reachable_hook("http://mattermost:80650/hooks/x") == "http://mattermost:80650/hooks/x"

    t = FakeTransport({"POST /hooks/abc123": {}})
    monkeypatch.setattr("vulnflow.net.urllib_transport", t)
    chat_sender(hook)("hello")
    method, url, _, body = t.calls[0]
    assert (method, url, json.loads(body)) == (
        "POST",
        "http://127.0.0.1:8065/hooks/abc123",
        {"text": "hello"},
    )


def _fix_rows():
    from vulnflow.findrows import FindingRow

    def row(project, component, version, vuln, purl="", source="GITHUB", tier=0, kev=False):
        name, _, pv = project.partition("@")
        return FindingRow(
            team="sysadm" if name.startswith("host:") else "dev",
            project=name,
            project_version=pv,
            project_uuid=f"p-{project}",
            component=component,
            version=version,
            component_uuid=f"c-{project}-{component}",
            vuln_id=vuln,
            vuln_uuid=f"v-{vuln}",
            severity="HIGH",
            source=source,
            purl=purl,
            tier=tier,
            kev=kev,
        )

    def deb(project, name, version, vuln):
        purl = f"pkg:deb/debian/{name}@{version}?arch=amd64&distro=debian-13"
        return row(project, name, version, vuln, purl, "OSV")

    jose = "github.com/go-jose/go-jose/v4"
    return [
        # one Debian update on two hosts: one package fix
        deb("host:web1", "libxml2", "2.9.13-1", "DEBIAN-CVE-2026-1"),
        deb("host:web2", "libxml2", "2.9.13-1", "DEBIAN-CVE-2026-1"),
        # waiting / nothing to do: counted only
        deb("host:web1", "libxml2", "2.9.13-1", "DEBIAN-CVE-2026-2"),
        deb("host:web1", "coreutils", "9.7-3", "DEBIAN-CVE-2026-3"),
        deb("host:web1", "dash", "0.5-1", "DEBIAN-CVE-2026-4"),
        row("host:web1", "thing", "1.0", "CVE-2026-9", "pkg:generic/thing@1.0", "NVD"),
        # an image: its Debian package and two npm fixes are one action
        row("container:app@1", "undici", "6.0.0", "GHSA-a", "pkg:npm/undici@6.0.0"),
        row("container:app@1", "brace-expansion", "5.0.0", "GHSA-b", "pkg:npm/brace-expansion@5.0.0"),
        deb("container:app@1", "libxml2", "2.9.13-1", "DEBIAN-CVE-2026-1"),
        # a Go module in a binary on two hosts, KEV on one: listed first
        row("host:web1", jose, "v4.1.5", "GHSA-c", f"pkg:golang/{jose}@v4.1.5", tier=2, kev=True),
        row("host:web2", jose, "v4.1.5", "GHSA-c", f"pkg:golang/{jose}@v4.1.5", tier=3),
    ]


def _patched_versions(m, url, h, b):
    """DT 5.2.2's vulnerability record for _fix_rows: fixes as affectedComponents ranges
    (what DT fills in), one as the older free-text patchedVersions."""

    def rng(identity, end="", **kw):
        return {"identityType": "PURL", "identity": identity, "versionType": "RANGE",
                **({"versionEndExcluding": end} if end else {}), **kw}  # fmt: skip

    jose = "pkg:golang/github.com/go-jose/go-jose/v4"
    records = {
        "GHSA-a": {
            "affectedComponents": [rng("pkg:npm/undici", "6.1.0"), rng("pkg:npm/other", "9.9.9")]
        },
        "GHSA-b": {"patchedVersions": "5.0.1, 6.0.1"},
        "GHSA-c": {"affectedComponents": [rng(jose, "4.1.6"), rng(jose, versionEndIncluding="3.0.5")]},
    }
    vid = url.rsplit("/", 1)[1]
    return Response(200, json.dumps(records.get(vid, {"patchedVersions": None})).encode(), {})


def test_dt_fixed_versions_reads_affected_component_ranges():
    """DT 5.2.2 leaves patchedVersions null and keeps the fix as versionEndExcluding of the
    package's range (seen live 2026-12-02); `patches` and the TUI's Fix line read it too."""
    from vulnflow.patches import dt_fixed_versions, purl_base

    assert purl_base("pkg:golang/stdlib@go1.24.6?type=module#x") == "pkg:golang/stdlib"
    assert purl_base("pkg:npm/%40scope/a@1.0") == "pkg:npm/%40scope/a"
    rec = {
        "affectedComponents": [
            {"identityType": "PURL", "identity": "pkg:golang/stdlib", "versionEndExcluding": "1.24.7"},
            {"identityType": "PURL", "identity": "pkg:golang/stdlib", "versionEndExcluding": "1.25.1"},
            {"identityType": "PURL", "identity": "pkg:golang/stdlib", "versionEndIncluding": "1.23.0"},
            {"identityType": "PURL", "identity": "pkg:golang/other", "versionEndExcluding": "9"},
            {"identityType": "CPE", "identity": "cpe:2.3:a:golang:go", "versionEndExcluding": "8"},
        ],
        "patchedVersions": "1.25.1, 2.0",
    }
    assert dt_fixed_versions(rec, "pkg:golang/stdlib@go1.24.6") == ["1.24.7", "1.25.1", "2.0"]
    assert dt_fixed_versions({"patchedVersions": None}, "pkg:npm/x@1") == []


class _FakeTracker:
    age_days = 3.0

    def lookup(self, cve, packages, release):
        from vulnflow.debian import DebianInfo

        assert release == "trixie"
        table = {
            "CVE-2026-1": ("resolved", "2.9.14-1"),  # update
            "CVE-2026-2": ("open", ""),  # no fix yet
            "CVE-2026-3": ("resolved", "9.5-1"),  # already fixed in what runs
        }
        if cve not in table:
            return None  # no tracker entry: not classified
        status, fixed = table[cve]
        return DebianInfo(sorted(packages)[0], release, status, "medium", fixed)


def test_fixes_group_open_findings_by_what_to_change():
    """#208: one change per Debian package on hosts, per image, per dependency fix; the
    rest counted; each vulnerability's fixed versions read once."""
    import datetime as dt_

    from vulnflow.fixes import (
        ALREADY_FIXED,
        NO_FIX,
        NOT_CLASSIFIED,
        NOT_RECORDED,
        FixLookup,
        group_fixes,
        text_lines,
    )

    today = dt_.date.today().isoformat()
    carriers = {  # the agent's vulnflow:carrier (#217): a newer containerd.io on web1 only
        "web1": f"apt containerd.io 2.4.2-4 -> 2.4.3-1 {today}",
        "web2": f"apt containerd.io 2.4.2-4 current {today}",
    }

    def props(m, url, h, b):
        host = next((k for k in carriers if f"host:{k}-" in url), "")
        body = (
            [{"groupName": "vulnflow", "propertyName": "carrier", "propertyValue": carriers[host]}]
            if host
            else []
        )
        return Response(200, json.dumps(body).encode(), {})

    t = FakeTransport({"GET /api/v1/vulnerability/source/": _patched_versions, "GET /property": props})
    dt = DependencyTrack("http://dt", "k", transport=t)
    fx = group_fixes(_fix_rows(), FixLookup(dt, _FakeTracker()), lambda r: r.kev)

    assert [(g.kind, g.title, g.findings) for g in fx.groups] == [
        ("dependency", "github.com/go-jose/go-jose/v4 v4.1.5 -> 4.1.6", 2),  # KEV first
        ("image", "container:app@1: update or rebuild the image", 3),
        ("package", "libxml2 (trixie) -> 2.9.14-1", 2),
    ]
    jose, image, pkg = fx.groups
    assert jose.carrier == "update containerd.io 2.4.2-4 -> 2.4.3-1 (may contain the fix)"
    assert image.carrier == "" and pkg.carrier == ""
    assert jose.kev and jose.tier == 2 and jose.projects == ["host:web1", "host:web2"]
    assert image.changes == {
        "brace-expansion 5.0.0": "5.0.1",  # the fix for the installed branch
        "libxml2 2.9.13-1": "2.9.14-1",
        "undici 6.0.0": "6.1.0",
    }
    assert pkg.teams == ["sysadm"] and not pkg.kev
    assert fx.buckets == {NO_FIX: 1, ALREADY_FIXED: 1, NOT_RECORDED: 1, NOT_CLASSIFIED: 1}
    assert fx.total == 11 and fx.errors == []
    # DT read once per vulnerability, Debian findings never
    looked_up = sorted(c[1].rsplit("/", 1)[1] for c in t.calls if "/vulnerability/" in c[1])
    assert looked_up == ["CVE-2026-9", "GHSA-a", "GHSA-b", "GHSA-c"]
    # carriers only for dependency fixes, once per component
    assert sorted(c[1].split("/component/")[1] for c in t.calls if c[1].endswith("/property")) == [
        "c-host:web1-github.com/go-jose/go-jose/v4/property",
        "c-host:web2-github.com/go-jose/go-jose/v4/property",
    ]

    text = "\n".join(text_lines(fx, top=2))
    assert text.startswith("3 fix(es) close 7 of 11 open finding(s); 4 have nothing to do yet")
    assert "P2 KEV     2 finding(s)  dependency" in text
    assert "              update containerd.io 2.4.2-4 -> 2.4.3-1 (may contain the fix)" in text
    assert "undici 6.0.0 -> 6.1.0" in text and "in host:web1, host:web2 (team sysadm)" in text
    assert "libxml2 (trixie)" not in text and "... 1 more fix(es); --top 0 lists all" in text
    assert f"      1  {NO_FIX}" in text
    j = fx.to_json()
    assert j["fixes"][0]["vulnerabilities"] == ["GHSA-c"] and j["waiting"][NOT_RECORDED] == 1


def test_fixes_one_change_per_component_version_to_the_highest_fix():
    """Seen live: stdlib go1.24.4 in one binary listed once per advisory (-> 1.24.8,
    -> 1.25.10, -> 1.26.9). One update closes them all; commit-built Go modules match
    every advisory and are only counted."""
    from vulnflow.findrows import FindingRow
    from vulnflow.fixes import PSEUDO, FixLookup, group_fixes

    def row(project, version, vuln, name="stdlib"):
        return FindingRow(
            team="sysadm", project=project, project_version="", project_uuid=project,
            component=name, version=version, component_uuid="c", vuln_id=vuln,
            vuln_uuid=vuln, severity="HIGH", source="OSV", purl=f"pkg:golang/{name}@{version}",
        )  # fmt: skip

    fixed = {"GO-1": "1.24.8", "GO-2": "1.26.9", "GO-3": "1.25.10"}

    def record(m, url, h, b):
        vid = url.rsplit("/", 1)[1]
        ac = [
            {"identityType": "PURL", "identity": "pkg:golang/stdlib", "versionEndExcluding": fixed[vid]}
        ]
        return Response(200, json.dumps({"affectedComponents": ac}).encode(), {})

    dt = DependencyTrack(
        "http://dt", "k", transport=FakeTransport({"GET /api/v1/vulnerability/": record})
    )
    rows = [row("host:a", "go1.24.4", v) for v in fixed] + [
        row("container:img", "go1.24.4", v) for v in fixed
    ]
    rows.append(row("host:a", "v0.0.0-20261105150651-e2e28adeee2c", "GO-1", "github.com/x/y"))
    fx = group_fixes(rows, FixLookup(dt), lambda r: False)
    assert [(g.title, g.findings) for g in fx.groups] == [  # a tie: by title
        ("container:img: update or rebuild the image", 3),
        ("stdlib go1.24.4 -> 1.26.9", 3),
    ]
    assert fx.groups[0].changes == {"stdlib go1.24.4": "1.26.9"}
    assert fx.buckets == {PSEUDO: 1}


def test_fixes_osv_is_opt_in_and_skips_unversioned_and_debian_failures():
    from vulnflow.fixes import NOT_CLASSIFIED, NOT_RECORDED, FixLookup, group_fixes

    rows = [r for r in _fix_rows() if r.vuln_id in ("CVE-2026-9", "DEBIAN-CVE-2026-1")]
    t = FakeTransport({"GET /api/v1/vulnerability/source/": {}})
    dt = DependencyTrack("http://dt", "k", transport=t)

    class Broken:
        def lookup(self, *a):
            raise OSError("no tracker file")

    fx = group_fixes(rows, FixLookup(dt, Broken()), lambda r: False)
    assert fx.groups == [] and fx.buckets == {NOT_RECORDED: 1, NOT_CLASSIFIED: 3}
    assert fx.errors == ["Debian tracker: no tracker file"]  # reported once, then skipped

    events = [{"introduced": "0"}, {"fixed": "1.2"}]
    affected = [{"package": {"name": "thing"}, "ranges": [{"events": events}]}]
    osv_t = FakeTransport({"POST /v1/query": {"vulns": [{"id": "CVE-2026-9", "affected": affected}]}})
    from vulnflow.clients import OSV

    nvd = [r for r in rows if r.vuln_id == "CVE-2026-9"]  # NVD records carry no fix
    fx = group_fixes(nvd, FixLookup(dt, None, OSV(transport=osv_t)), lambda r: False)
    assert [g.title for g in fx.groups] == ["thing 1.0 -> 1.2"]


def test_fixes_command_json(tmp_path, monkeypatch, capsys):
    from vulnflow.__main__ import main

    vuln = {"uuid": "V-1", "vulnId": "GHSA-x", "source": "GITHUB", "severity": "HIGH"}
    comp = {"uuid": "c1", "name": "undici", "version": "6.0.0", "purl": "pkg:npm/undici@6.0.0"}
    project = {"uuid": "p1", "name": "container:app", "version": "1", "active": True,
               "tags": [{"name": "team-dev"}]}  # fmt: skip
    fake = FakePortfolio([project], {"p1": [{"component": comp, "vulnerability": vuln, "analysis": {}}]})

    def dt_transport(method, url, headers, body, timeout):
        if "/api/v1/vulnerability/source/GITHUB/vuln/GHSA-x" in url:
            return Response(200, json.dumps({"patchedVersions": "6.1.0"}).encode(), {})
        return fake(method, url, headers, body, timeout)

    monkeypatch.setattr(
        "vulnflow.__main__._dtrack",
        lambda required=False: DependencyTrack("http://dt", "k", transport=dt_transport),
    )
    env_file = tmp_path / ".env"
    env_file.write_text("")
    args = ["--env-file", str(env_file), "--inventory", str(INV), "--data-dir", str(tmp_path)]
    assert main([*args, "fixes", "--team", "nobody"]) == 2
    capsys.readouterr()
    assert main([*args, "fixes", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["fixes"] == [
        {
            "kind": "image",
            "fix": "container:app@1: update or rebuild the image",
            "changes": ["undici 6.0.0 -> 6.1.0"],
            "findings": 1,
            "projects": ["container:app@1"],
            "teams": ["dev"],
            "tier": out["fixes"][0]["tier"],
            "kev": False,
            "vulnerabilities": ["GHSA-x"],
            "carrier": "",
        }
    ]
    assert out["waiting"] == {} and out["errors"] == []


def test_report_lists_fixes_before_findings():
    from vulnflow import report as rp
    from vulnflow.fixes import FixLookup, group_fixes

    t = FakeTransport({"GET /api/v1/vulnerability/source/": _patched_versions})
    fx = group_fixes(
        _fix_rows(),
        FixLookup(DependencyTrack("http://dt", "k", transport=t), _FakeTracker()),
        lambda r: r.kev,
    )
    s = rp.fixes_section(fx, tracker_age=3.0)
    text = s.text()
    assert s.title == "Fixes" and not s.notable
    assert "**3** fix(es) close **7** of 11 open findings" in text
    assert "**P2** | KEV | 2 | `github.com/go-jose/go-jose/v4 v4.1.5 -> 4.1.6` | 2 | sysadm" in text
    assert "container:app@1 | dev" in text  # one project: named, not counted
    assert "1 Debian has no fix yet" in text and "Debian tracker data is 3 days old." in text


def test_tui_fixes_tab(inv, tmp_path):
    from vulnflow import tui

    seen = []

    def fixes(rows, width):
        seen.append(len(rows))
        return ["2 fix(es) close 3 of 3 open finding(s)", "x" * 300]

    app = tui.App(
        tui.Sources(
            findings=lambda: (_fix_rows(), []),
            alerts=lambda: [],
            hosts=lambda w: [],
            updates=lambda: [],
            details=lambda r: [],
            write=None,
            fixes=fixes,
        )
    )
    app.reload()
    scr = FakeScreen(["5"])
    assert app.handle(scr, scr.getch())
    app.draw(scr)
    assert "[5 Fixes]" in scr.lines[0] and scr.lines[1].startswith("2 fix(es) close")
    assert len(scr.lines[2]) <= 120 and seen == [11]
    app.draw(scr)
    assert seen == [11]  # computed once, until `r`
    app.src.fixes = None
    app.cache.clear()
    app.draw(scr)
    assert scr.lines[1] == "(not available)"


def test_manual_triage_recalculates_metrics_of_touched_projects_only():
    """ignore/unignore/TUI writes: DT 5.2.2 would show them only after its daily run."""
    from vulnflow.net import Http
    from vulnflow.triage import refresh_touched_metrics

    t = FakeTransport({"GET /api/v1/metrics/": {}})
    http = Http("http://dt", transport=t)
    assert refresh_touched_metrics(http, []) == [] and t.calls == []  # nothing written
    assert refresh_touched_metrics(http, ["p2", "p1", "p2"]) == []
    assert [(m, u) for m, u, _, _ in t.calls] == [
        ("GET", "http://dt/api/v1/metrics/project/p1/refresh"),
        ("GET", "http://dt/api/v1/metrics/project/p2/refresh"),
        ("GET", "http://dt/api/v1/metrics/portfolio/refresh"),
    ]
    # a failed refresh is reported, never raised: the analyses are already written
    t = FakeTransport({"GET /api/v1/metrics/portfolio/": {}})
    errors = refresh_touched_metrics(Http("http://dt", transport=t), ["p1"])
    assert len(errors) == 1 and errors[0].startswith("metrics of project p1: ")
    assert t.calls[-1][1] == "http://dt/api/v1/metrics/portfolio/refresh"


def test_dt2dojo_recalculates_dt_metrics_only_after_writing_analyses(inv, tmp_path):
    def finding(vuln_id):
        vuln = {
            "uuid": f"V-{vuln_id}",
            "vulnId": vuln_id,
            "severity": "HIGH",
            "aliases": [{"cveId": "CVE-1"}],
        }
        return {"component": {"uuid": "c1", "name": "aiohttp"}, "vulnerability": vuln, "analysis": {}}

    project = {
        "uuid": "p1",
        "name": "container:app",
        "version": "1",
        "active": True,
        "tags": [{"name": "team-dev"}],
    }
    portfolio = FakePortfolio([project], {"p1": [finding("GHSA-a"), finding("PYSEC-a")]})

    def dt_transport(method, url, headers, body, timeout):
        if "/api/v1/metrics/" in url:  # FakePortfolio doesn't know the metrics endpoints
            portfolio.calls.append((method, url.split("://", 1)[1].split("/", 1)[1]))
            return Response(200, b"", {})
        return portfolio(method, url, headers, body, timeout)

    dojo_t = FakeTransport({"POST /reimport-scan/": {}, "GET /findings/": {"results": [], "next": None}})
    dt = DependencyTrack("http://dt", "k", transport=dt_transport)
    dojo = DefectDojo("http://dd", "k", transport=dojo_t)

    def metric_calls() -> list[str]:
        return [path for _, path in portfolio.calls if path.startswith("api/v1/metrics/")]

    dt_to_dojo(inv, dt, dojo, maintenance=dt, data_dir=tmp_path, dry_run=True)
    assert metric_calls() == []  # a dry run writes nothing, so nothing to recalculate

    rep = dt_to_dojo(inv, dt, dojo, maintenance=dt, data_dir=tmp_path)
    assert rep.errors == []
    assert "metrics: recalculated for 1 project(s) and the portfolio" in rep.done
    assert metric_calls() == ["api/v1/metrics/project/p1/refresh", "api/v1/metrics/portfolio/refresh"]

    again = dt_to_dojo(inv, dt, dojo, maintenance=dt, data_dir=tmp_path)
    assert again.errors == [] and len(metric_calls()) == 2  # nothing written: no recalculation


def test_finding_watch_links_to_opencve_via_aliases_and_to_dojo_and_dt():
    from vulnflow.findwatch import ChatLinks
    from vulnflow.ranking import Ranked

    def ranked(vuln_id, aliases=(), component_uuid="c-1"):
        return Ranked(
            team="dev",
            project="container:docker.io/grafana/grafana",
            project_version="13.3.2",
            component="github.com/grafana/grafana",
            version="13.3.2",
            vuln_id=vuln_id,
            severity="HIGH",
            tier=2,
            tier_name="P2 Attend",
            component_uuid=component_uuid,
            aliases=list(aliases),
        )

    links = ChatLinks("https://oc.ts.net/", "https://dd.ts.net", "https://dt.ts.net:8443")
    # a Go advisory: OpenCVE through its CVE alias, DefectDojo by its own id
    assert links.for_finding(ranked("GO-2024-3215", ["CVE-2024-9264", "GHSA-q99m-qcv4-fpm7"])) == (
        " · [OpenCVE](https://oc.ts.net/cve/CVE-2024-9264)"
        " [DefectDojo](https://dd.ts.net/simple_search?query=GO-2024-3215)"
        " [Dependency-Track](https://dt.ts.net:8443/components/c-1)"
    )
    # no CVE among the ids: no OpenCVE link
    assert links.for_finding(ranked("GHSA-x")).startswith(" · [DefectDojo](")
    # nothing configured: no links at all, and no dangling separator
    assert ChatLinks().for_finding(ranked("CVE-2024-1")) == ""
    assert ChatLinks(opencve="https://oc").for_finding(ranked("cve-2024-1")) == (
        " · [OpenCVE](https://oc/cve/CVE-2024-1)"
    )


def test_start_page_render_escapes_and_skips_bad_urls():
    from vulnflow.web import Service, render

    page = render(
        [
            Service("OpenCVE", "https://h.ts.net:8480/", "CVE feed", "admin"),
            Service("DefectDojo", "https://h.ts.net:8280", "Findings", 'a<b&"c'),
            Service("Bad", "javascript:alert(1)", "x", "admin"),
            Service("Empty", "", "x", "admin"),
        ]
    ).decode()
    assert '<a href="https://h.ts.net:8480">' in page  # trailing slash dropped
    assert "login: a&lt;b&amp;&quot;c (password in .env)" in page
    assert "javascript:" not in page and ">Empty<" not in page and ">Bad<" not in page
    assert "<script" not in page
    assert "No service URLs" in render([Service("Bad", "ftp://x", "x", "a")]).decode()


def test_start_page_http_routes_and_headers():
    from http.server import ThreadingHTTPServer

    from vulnflow.web import make_handler as web_handler

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), web_handler(b"<p>page</p>"))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        with urllib.request.urlopen(f"{url}/") as r:
            assert r.status == 200 and r.read() == b"<p>page</p>"
            assert r.headers["Content-Type"] == "text/html; charset=utf-8"
            assert "default-src 'none'" in r.headers["Content-Security-Policy"]
            assert r.headers["X-Frame-Options"] == "DENY"
        with urllib.request.urlopen(f"{url}/index.html?x=1") as r:
            assert r.read() == b"<p>page</p>"
        with urllib.request.urlopen(f"{url}/healthz") as r:
            assert json.loads(r.read()) == {"status": "ok"}
        head = urllib.request.Request(f"{url}/", method="HEAD")
        with urllib.request.urlopen(head) as r:
            assert r.status == 200 and r.read() == b""
            assert r.headers["Content-Length"] == str(len(b"<p>page</p>"))
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(f"{url}/.env")
        assert err.value.code == 404
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_start_page_services_from_env(monkeypatch):
    from vulnflow.__main__ import _start_page_services

    for k, v in {
        "OPENCVE_URL": "https://h.ts.net:8480",
        "DT_PUBLIC_API_URL": "https://h.ts.net:8180",
        "DT_UI_PORT": "8181",
        "DD_SITE_URL": "https://h.ts.net:8280",
        "DD_ADMIN_USER": "dojo",
        "MM_SITE_URL": "https://h.ts.net:8065",
    }.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("DT_PUBLIC_UI_URL", raising=False)
    svc = {s.name: s for s in _start_page_services()}
    assert svc["Dependency-Track"].url == "https://h.ts.net:8181"
    assert svc["DefectDojo"].login == "dojo"
    monkeypatch.delenv("VULNFLOW_WEB_MATTERMOST", raising=False)
    assert "Mattermost" not in {s.name for s in _start_page_services()}  # no local chat
    monkeypatch.setenv("VULNFLOW_WEB_MATTERMOST", "1")  # set by the chat overlay
    svc = {s.name: s for s in _start_page_services()}
    assert svc["Mattermost"].url == "https://h.ts.net:8065"


def _vc(entry: dict) -> dict:
    return {**entry, "kevSource": "VulnCheck"}


def test_kev_watch_catalog_channels_per_source_record_and_retry(inv, tmp_path):
    """#136: a channel per catalog, with its own record: CISA adding a CVE VulnCheck listed
    before is posted in the CISA channel (the team/SOC messages had it once), and a failed
    channel is retried alone."""
    from vulnflow import kevwatch

    state = tmp_path / "kev-seen.json"
    old = _kev_entry("CVE-2020-0001", "Microsoft", "Windows", "2020-01-01")
    # both catalogs already known to the team/SOC part, as on a running install
    state.write_text(json.dumps({"seen": ["CVE-2020-0001"], "sources": ["CISA", "VulnCheck"]}))
    cisa = {"CVE-2020-0001": {**old, "kevSource": "CISA"}}
    vc = {"CVE-2020-0001": _vc(old)}
    posts: dict[str, list[str]] = {"CISA": [], "VulnCheck": [], "soc": []}
    send = {"CISA": posts["CISA"].append, "VulnCheck": posts["VulnCheck"].append}

    def run(cisa, vc, catalog_send=send, **kw):
        index = {**vc, **cisa}  # CISA's entry wins, like KevCache.index
        return kevwatch.watch(
            inv,
            index,
            state,
            lambda: [("dev", "code:web@2", "openssl 3.0.1", "CVE-2026-0300")],
            None,
            posts["soc"].append,
            catalogs={"CISA": cisa, "VulnCheck": vc},
            catalog_send=catalog_send,
            **kw,
        )

    # first run of the channels: record each catalog, post nothing
    res = run(cisa, vc)
    assert res.channel_baseline == {"CISA": 1, "VulnCheck": 1} and not any(posts.values())
    assert kevwatch.load_channels(state) == {"CISA": {"CVE-2020-0001"}, "VulnCheck": {"CVE-2020-0001"}}
    assert _kev_state(state) == ({"CVE-2020-0001"}, {"CISA", "VulnCheck"})

    # VulnCheck lists one first: VulnCheck channel and SOC get it
    x = _kev_entry("CVE-2026-0300", "OpenSSL", "OpenSSL", "2026-11-20")
    vc = {**vc, "CVE-2026-0300": _vc(x)}
    res = run(cisa, vc)
    assert not posts["CISA"] and len(posts["soc"]) == 1
    (m,) = posts["VulnCheck"]
    assert m.startswith("New in VulnCheck KEV (1):")
    assert "CVE-2026-0300 OpenSSL OpenSSL: OpenSSL bug (VulnCheck KEV, added 2026-11-20)" in m
    assert "-> findings in dev" in m

    # CISA adds it later: CISA channel posts it, team/SOC don't again; CISA's channel fails
    # once and is retried alone
    cisa = {**cisa, "CVE-2026-0300": {**x, "dateAdded": "2026-11-28", "kevSource": "CISA"}}

    def broken(text):
        raise OSError("down")

    res = run(cisa, vc, {**send, "CISA": broken})
    assert res.errors == ["CISA KEV channel delivery failed: down"] and not res.new
    assert kevwatch.load_channels(state)["CISA"] == {"CVE-2020-0001"}
    posts["VulnCheck"].clear()
    res = run(cisa, vc, dry_run=True)
    assert [h.cve for h in res.channel_new["CISA"]] == ["CVE-2026-0300"] and not posts["CISA"]
    res = run(cisa, vc)
    (m,) = posts["CISA"]
    assert "(CISA KEV, added 2026-11-28)" in m and len(posts["soc"]) == 1 and not posts["VulnCheck"]
    assert not res.errors and kevwatch.load_channels(state)["CISA"] == set(cisa)

    # no token any more: no VulnCheck catalog, its record stays; a catalog without a
    # webhook keeps no record
    res = run(cisa, {}, {"VulnCheck": posts["VulnCheck"].append})
    assert not res.channel_new and "VulnCheck" in kevwatch.load_channels(state)


def test_kev_catalog_message_lists_every_entry_matches_first():
    from vulnflow import kevwatch

    hits = [
        kevwatch.KevHit(f"CVE-2026-{i:04d}", "Acme", "Widget", "bug", "2026-11-01", False, "VulnCheck")
        for i in range(43)
    ]
    hits[28].follows = ["network"]
    msg = kevwatch.format_catalog("VulnCheck", hits)
    assert msg is not None
    lines = msg.splitlines()
    assert lines[0] == "New in VulnCheck KEV (43):" and len(lines) == 44  # every entry
    assert lines[1].startswith("- CVE-2026-0028") and lines[1].endswith("-> network follows")
    assert lines[-1].startswith("- CVE-2026-0042")
    assert kevwatch.split_post(msg) == [msg]  # short enough for one post
    assert kevwatch.format_catalog("CISA", []) is None


def test_kev_long_message_is_posted_in_numbered_parts(inv):
    from vulnflow import kevwatch

    hits = [
        kevwatch.KevHit(
            f"CVE-2026-{i:04d}", "Acme", "Widget " * 20, "bug", "2026-11-01", False, "VulnCheck"
        )
        for i in range(300)
    ]
    msg = kevwatch.format_catalog("VulnCheck", hits)
    assert msg is not None and len(msg) > kevwatch.MAX_POST
    parts = kevwatch.split_post(msg)
    assert len(parts) > 1 and all(len(p) <= kevwatch.MAX_POST for p in parts)
    assert parts[0].startswith(f"New in VulnCheck KEV (300), part 1/{len(parts)}:\n- CVE-2026-0000")
    assert parts[1].startswith(f"New in VulnCheck KEV (300), part 2/{len(parts)}:\n- CVE-")
    entries = [line for p in parts for line in p.splitlines()[1:]]
    assert entries == msg.splitlines()[1:]  # nothing lost, nothing repeated, in order

    sent: list[str] = []
    res = kevwatch.WatchResult()
    assert kevwatch._deliver(res, [(sent.append, msg, "VulnCheck KEV channel")])
    assert sent == parts and res.errors == []

    def flaky(text: str) -> None:
        if ", part 2/" in text:
            raise OSError("hook down")

    res = kevwatch.WatchResult()
    assert not kevwatch._deliver(res, [(flaky, msg, "VulnCheck KEV channel")])
    assert res.errors == ["VulnCheck KEV channel delivery failed: hook down"]  # retried next run


def test_kev_watch_cli_catalog_webhook_and_mm_bootstrap_channels(tmp_path, monkeypatch, capsys):
    from vulnflow.__main__ import main

    catalog = {"vulnerabilities": [_kev_entry("CVE-2020-0001", "Microsoft", "Windows", "2020-01-01")]}
    posted: list[str] = []

    def hook(m, url, h, b):
        posted.append(json.loads(b)["text"])
        return Response(200, b"ok", {})

    t = FakeTransport(
        {
            "GET known_exploited_vulnerabilities.json": lambda m, u, h, b: Response(
                200, json.dumps(catalog).encode(), {}
            ),
            "POST chat.example/hooks/kev-cisa": hook,
        }
    )
    monkeypatch.setattr("vulnflow.net.urllib_transport", t)
    for k, v in {
        "VULNFLOW_CHAT_WEBHOOK": "",
        "VULNFLOW_SOC_WEBHOOK": "",
        "VULNFLOW_KEV_WEBHOOK_CISA": "http://chat.example/hooks/kev-cisa",
        "VULNFLOW_KEV_WEBHOOK_VULNCHECK": "http://chat.example/hooks/kev-vulncheck",
        "VULNCHECK_API_TOKEN": "",
        "VULNFLOW_ENRICH_KEV": "1",
        "DT_API_KEY": "",
    }.items():
        monkeypatch.setenv(k, v)
    env_file = tmp_path / ".env"
    env_file.write_text("")
    args = ["--env-file", str(env_file), "--inventory", str(INV), "--data-dir", str(tmp_path)]
    assert main([*args, "kev-watch"]) == 0
    assert "CISA KEV channel, first run, 1 entries recorded" in capsys.readouterr().out
    catalog["vulnerabilities"].append(_kev_entry("CVE-2026-0011", "Citrix", "NetScaler", "2026-11-25"))
    (tmp_path / "kev.json").unlink()
    assert main([*args, "kev-watch"]) == 0
    assert "new   CISA KEV channel: 1 entries" in capsys.readouterr().out
    (m,) = posted  # no token: nothing for the VulnCheck webhook
    assert m.startswith("New in CISA KEV (1):\n- CVE-2026-0011 Citrix NetScaler")

    # mm-bootstrap: kev-cisa always, kev-vulncheck only with a token
    asked: list[tuple[str, ...]] = []

    def fake_bootstrap(url, *, channels, **kw):
        asked.append(channels)
        return {c: f"http://mattermost:8065/hooks/{c}" for c in channels}

    monkeypatch.setattr("vulnflow.bootstrap.bootstrap_mattermost", fake_bootstrap)
    monkeypatch.setenv("MM_ADMIN_PASSWORD", secrets.token_hex(8))
    assert main([*args, "mm-bootstrap"]) == 0
    assert asked[-1] == ("alerts", "soc", "kev-cisa")
    monkeypatch.setenv("VULNCHECK_API_TOKEN", secrets.token_hex(8))
    assert main([*args, "mm-bootstrap"]) == 0
    assert asked[-1] == ("alerts", "soc", "kev-cisa", "kev-vulncheck")
    written = env_file.read_text()
    assert "VULNFLOW_KEV_WEBHOOK_VULNCHECK=http://mattermost:8065/hooks/kev-vulncheck" in written


_COMPLETE_DRIVER = """
src=$1; shift
. "$src"
vulnflow() { python3 -m vulnflow "$@"; }
COMP_WORDS=("$@")
COMP_CWORD=$(( $# - 1 ))
case "${COMP_WORDS[0]}" in
  *vulnflow.sh) _vulnflow_sh ;;
  *) _vulnflow_py ;;
esac
echo "${COMPREPLY[*]}"
"""


def test_completion_covers_script_and_cli_and_completes_in_bash(tmp_path, monkeypatch):
    """#141: generated from vulnflow.sh's case block and the argparse parser, so it can't
    drift; driven through a real bash."""
    from vulnflow.__main__ import build_parser
    from vulnflow.completion import SCRIPT_ARGS, _subparsers, bash_script, script_commands

    commands = script_commands(ROOT / "vulnflow.sh")
    assert {"setup", "up", "report", "upgrade", "destroy", "completion"} <= set(commands)
    assert set(SCRIPT_ARGS) <= set(commands)  # every fixed-argument entry is a real command
    ap = build_parser()
    subs = _subparsers(ap)
    # vulnflow.sh's fixed choices match the Python CLI's where both have them

    def choices(sub: str, dest: str) -> set[str]:
        return {str(c) for a in subs[sub]._actions if a.dest == dest for c in a.choices or ()}

    assert choices("report", "kind") == {"daily", "weekly", "pqc"} <= set(SCRIPT_ARGS["report"])
    assert choices("newsletter", "mode") == set(SCRIPT_ARGS["newsletter"])
    script = tmp_path / "completion.sh"
    script.write_text(bash_script(ap, ROOT / "vulnflow.sh"))
    text = script.read_text()
    (top,) = [line for line in text.splitlines() if line.startswith('    "") words=')]
    assert '"sync ' in top and "_complete" not in top  # the helper is not offered
    for name in subs:
        assert f"    {name}) words=" in text
    import shutil

    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("no bash")
    subprocess.run([bash, "-n", str(script)], check=True)  # noqa: S603 - our generated file

    driver = tmp_path / "drive.sh"
    driver.write_text(_COMPLETE_DRIVER)
    (tmp_path / "machines.toml").write_text('[hosts.alpha]\nos = "linux"\n[hosts.beta]\nos = "linux"\n')
    monkeypatch.setenv("VULNFLOW_MACHINES", str(tmp_path / "machines.toml"))

    def complete(*words: str) -> str:
        r = subprocess.run(  # noqa: S603 - fixed argv: bash, our driver and script
            [bash, str(driver), str(script), *words],
            cwd=ROOT,  # the driver's vulnflow function runs python3 -m vulnflow here
            capture_output=True,
            text=True,
            check=True,
        )
        return r.stdout.strip()

    assert complete("./vulnflow.sh", "rep") == "report"
    assert complete("./vulnflow.sh", "upgrade", "d") == "dojo dtrack"
    assert complete("./vulnflow.sh", "report", "daily", "--") == "--always"
    assert complete("./vulnflow.sh", "cli", "kev-") == "kev-watch"
    assert complete("./vulnflow.sh", "cli", "kev-watch", "") == ""
    assert complete("vulnflow", "agent-") == "agent-bundle agent-revoke"
    assert complete("vulnflow", "--env-file", "x", "kev") == "kev-watch"  # option value skipped
    assert complete("vulnflow", "ignore", "--state", "N") == "NOT_AFFECTED"
    assert complete("vulnflow", "agent-revoke", "") == "--help alpha beta"


def test_completion_host_names_tolerate_missing_or_bad_toml(tmp_path):
    from vulnflow.completion import host_names

    assert host_names(tmp_path / "missing.toml") == []
    bad = tmp_path / "bad.toml"
    bad.write_text("[hosts\n")
    assert host_names(bad) == []
    odd = tmp_path / "odd.toml"
    odd.write_text('[hosts."a b"]\n[hosts.ok-1]\n')
    assert host_names(odd) == ["ok-1"]  # nothing a shell would split or interpret


# --------------------------------------------------------------- HTTP hardening (net.py)
def test_http_sends_its_credentials_only_to_its_own_origin():
    from vulnflow.net import Http

    key = secrets.token_hex(8)
    t = FakeTransport({"GET ": {"results": []}})
    h = Http("https://dd.example:443/api/v2", headers={"Authorization": f"Token {key}"}, transport=t)
    h.get("findings/")
    h.get("https://dd.example/api/v2/findings/?offset=500")  # default port: same origin
    h.get("https://evil.example/api/v2/findings/?offset=500")
    h.get("http://dd.example/api/v2/findings/")  # another scheme is another origin
    auth = [c[2].get("Authorization") for c in t.calls]
    assert auth == [f"Token {key}", f"Token {key}", None, None]
    assert all(c[2]["User-Agent"] for c in t.calls)


def test_http_secret_url_is_not_in_errors():
    from vulnflow.net import Http, HttpError

    hook = "hooks/" + secrets.token_hex(13)
    t = FakeTransport({})  # 404 for everything
    with pytest.raises(HttpError) as e:
        Http(f"http://mm:8065/{hook}", transport=t, secret_url=True).post("", json_body={})
    assert hook not in str(e.value) and "http://mm:8065/" in str(e.value)


def test_redirects_drop_credentials_across_origins_and_refuse_downgrade():
    import urllib.error
    import urllib.request

    from vulnflow.net import _SameOriginRedirects

    key = secrets.token_hex(8)
    handler = _SameOriginRedirects()

    def follow(old: str, new: str) -> urllib.request.Request:
        req = urllib.request.Request(old, headers={"X-Api-Key": key, "Accept": "a/b"})
        out = handler.redirect_request(req, None, 302, "Found", {}, new)
        assert out is not None
        return out

    same = follow("https://dt.example/api/x", "https://dt.example/api/y")
    assert same.get_header("X-api-key") == key
    other = follow("https://api.example/x", "https://cdn.example/y")
    assert other.get_header("X-api-key") is None and other.get_header("Accept") == "a/b"
    with pytest.raises(urllib.error.HTTPError):
        follow("https://api.example/x", "http://api.example/x")


def test_transport_read_limit():
    import io

    from vulnflow.net import _read

    assert _read(io.BytesIO(b"x" * 10), 10) == b"x" * 10
    with pytest.raises(OSError, match="larger than 10"):
        _read(io.BytesIO(b"x" * 11), 10)


def test_receiver_handler_has_a_socket_timeout():
    from vulnflow.receiver import make_handler

    assert make_handler(object(), secrets.token_hex(16)).timeout == 30  # type: ignore[arg-type]


# ---------------------------------------------------- outside text in chat and mail
EVIL_TITLE = (
    "Bug @channel @all <!here> see [docs](https://evil.example/x) ![i](https://e.example/p)\nfake line"
)


def test_plain_breaks_mentions_links_and_lines():
    from vulnflow.textsafe import ZWSP, plain

    t = plain(EVIL_TITLE)
    assert "@channel" not in t and "@all" not in t and "<!here>" not in t
    assert "](" not in t and "\n" not in t
    assert t.replace(ZWSP, "") == " ".join(EVIL_TITLE.split())  # still reads the same


def test_outside_titles_cannot_ping_or_link_in_chat_and_mail():
    from vulnflow import kevwatch
    from vulnflow.receiver import Alert, alert_line
    from vulnflow.report import Section, Table, _alert_what, render_html

    a = Alert(
        "2026-11-30T00:00:00Z", "org", "proj", "dev", "CVE-2026-1", 9.8, ["created"], 1, "P1",
        ["kev"], True, 0.5, 0.9, {}, "", [], title=EVIL_TITLE, products=["acme:@all"],
    )  # fmt: skip
    line = alert_line(a, "https://opencve.example")
    assert "@channel" not in line and "@all" not in line and "](" not in line
    assert line.endswith("https://opencve.example/cve/CVE-2026-1")  # our own link is kept
    h = kevwatch.KevHit("CVE-2026-1", "Acme", "@here", EVIL_TITLE, "2026-11-01", False, "CISA")
    assert "@here" not in kevwatch._head(h) and "](" not in kevwatch._head(h)
    what = _alert_what({"title": EVIL_TITLE})
    page = render_html("daily", [Section("Alerts", [Table(["What"], [[what]])])])
    assert "evil.example" in page and 'href="https://evil.example' not in page


# ------------------------------------------------------- each glue container's .env slice
ENV_READ_RE = re.compile(
    r"""\b(?:env|env_flag|environ\.get|getenv)\(\s*f?["']([A-Z][A-Z0-9_]*)(\{)?""", re.VERBOSE
)


def test_every_setting_the_code_reads_is_scoped():
    from vulnflow import envscope

    known = set(envscope.HOST_ONLY) | set(envscope.WEB_KEYS)
    for keys in envscope.SERVICE_KEYS.values():
        known |= set(keys)
    read: set[str] = set()
    for f in (ROOT / "vulnflow").glob("*.py"):
        read |= {m.group(1) for m in ENV_READ_RE.finditer(f.read_text(encoding="utf-8"))}
    # the per-catalog KEV webhooks are read through CATALOG_CHANNELS, the chat channels by prefix
    from vulnflow.kevwatch import CATALOG_CHANNELS

    read |= {key for key, _ in CATALOG_CHANNELS.values()}
    assert read and read - known == set(), "add new settings to vulnflow/envscope.py"
    assert "DT_API_KEY" in read and "VULNFLOW_WEBHOOK_TOKEN" in read  # the scan works


def test_glue_env_gives_each_service_only_its_settings(tmp_path):
    from vulnflow.__main__ import main

    vals = {k: secrets.token_hex(6) for k in (
        "DT_ADMIN_PASSWORD", "DD_ADMIN_PASSWORD", "MM_ADMIN_PASSWORD", "POSTGRES_PASSWORD",
        "DT_API_KEY", "DT_MAINTENANCE_API_KEY", "DD_API_KEY", "VULNFLOW_WEBHOOK_TOKEN",
        "OPENCVE_TOKEN", "VULNFLOW_CHAT_WEBHOOK", "VULNFLOW_CHAT_WEBHOOK_KERNEL",
        "VULNFLOW_KEV_WEBHOOK_CISA", "VULNCHECK_API_TOKEN",
    )}  # fmt: skip
    env = tmp_path / ".env"
    env.write_text(
        "# comment\n\n" + "".join(f"{k}={v}\n" for k, v in vals.items()) + 'OPENCVE_URL="https://o.x"\n'
    )
    out = tmp_path / "glue"
    assert main(["--env-file", str(env), "glue-env", "--out", str(out)]) == 0
    assert out.stat().st_mode & 0o777 == 0o700

    def keys(service: str) -> set[str]:
        f = out / f"{service}.env"
        assert f.stat().st_mode & 0o777 == 0o600
        return {line.partition("=")[0] for line in f.read_text().splitlines()}

    admin = {"DT_ADMIN_PASSWORD", "DD_ADMIN_PASSWORD", "MM_ADMIN_PASSWORD", "POSTGRES_PASSWORD"}
    receiver, dt2dojo = keys("receiver"), keys("dt2dojo")
    assert not (receiver | dt2dojo) & admin
    assert receiver == {
        "VULNFLOW_WEBHOOK_TOKEN", "OPENCVE_TOKEN", "VULNFLOW_CHAT_WEBHOOK",
        "VULNFLOW_CHAT_WEBHOOK_KERNEL", "VULNCHECK_API_TOKEN", "OPENCVE_URL",
    }  # fmt: skip
    assert dt2dojo == {
        "DT_API_KEY", "DT_MAINTENANCE_API_KEY", "DD_API_KEY", "VULNFLOW_CHAT_WEBHOOK",
        "VULNFLOW_CHAT_WEBHOOK_KERNEL", "VULNFLOW_KEV_WEBHOOK_CISA", "VULNCHECK_API_TOKEN",
        "OPENCVE_URL",
    }  # fmt: skip
    assert 'OPENCVE_URL="https://o.x"' in (out / "dt2dojo.env").read_text()  # lines verbatim


def test_glue_compose_uses_the_slices_not_the_whole_env():
    text = (ROOT / "deploy" / "docker-compose.glue.yml").read_text(encoding="utf-8")
    assert "../.env" not in text
    assert "env_file: ../data/glue/receiver.env" in text
    assert "env_file: ../data/glue/dt2dojo.env" in text
    assert "vulnflow glue-env" in (ROOT / "vulnflow.sh").read_text(encoding="utf-8")


def test_dt2dojo_appends_to_the_host_ledger():
    """#181: one ignore ledger. dt2dojo's triage rules write the host's data/ignored.jsonl,
    which `ignore`, the TUI, `unignore` and the reports use, not a copy in its volume."""
    text = (ROOT / "deploy" / "docker-compose.glue.yml").read_text(encoding="utf-8")
    dt2dojo = text[text.index("\n  dt2dojo:") : text.index("\nvolumes:")]
    assert "      - ../data/ignored.jsonl:/app/data/ignored.jsonl\n" in dt2dojo
    assert "      - vulnflow-data:/app/data\n" in dt2dojo  # the rest of its state
    assert '    group_add: ["${VULNFLOW_GID:?set by vulnflow.sh}"]\n' in dt2dojo
    sh = (ROOT / "vulnflow.sh").read_text(encoding="utf-8")
    body = sh[sh.index("glue_compose() {") : sh.index("\n}\n", sh.index("glue_compose() {"))]
    # created before compose sees it (else Docker makes a directory), writable by the group
    assert ": >data/ignored.jsonl" in body and "chmod g+w data/ignored.jsonl" in body
    assert body.index("export VULNFLOW_UID VULNFLOW_GID") < body.index(
        "files+=(-f deploy/docker-compose.glue-machines"
    )


# ------------------------------------------------------------- second review: small fixes
def test_opencve_paths_keep_payload_values_in_one_segment():
    from vulnflow.clients import OpenCVE

    t = FakeTransport({"GET ": {"tracker": None}, "PATCH ": {}})
    oc = OpenCVE("http://o", secrets.token_hex(8), "org", transport=t)
    oc.get_tracker("dev/../../admin", "CVE-2026-1/../x")
    oc.set_status("dev", "CVE-2026-1?x=1", "to_evaluate")
    urls = [c[1] for c in t.calls]
    assert urls[0].endswith("/projects/dev%2F..%2F..%2Fadmin/cves/CVE-2026-1%2F..%2Fx")
    assert urls[1].endswith("/projects/dev/cves/CVE-2026-1%3Fx%3D1")


def test_receiver_rejects_a_bad_content_length():
    import http.client
    import queue
    from http.server import ThreadingHTTPServer
    from types import SimpleNamespace

    from vulnflow.receiver import make_handler

    token = secrets.token_hex(16)
    pipe = SimpleNamespace(q=queue.Queue())
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(pipe, token))  # type: ignore[arg-type]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=5)
        c.putrequest("POST", "/opencve")
        c.putheader("X-Vulnflow-Token", token)
        c.putheader("Content-Length", "abc")
        c.endheaders()
        assert c.getresponse().status == 400
        assert pipe.q.empty()
    finally:
        srv.shutdown()
        srv.server_close()


def test_plain_drops_terminal_and_bidi_controls():
    from vulnflow.textsafe import plain

    t = plain("evil\x1b]0;owned\x07 \x1b[2J title‮gnp.exe\x9b31m\tok")
    assert "\x1b" not in t and "\x07" not in t and "\x9b" not in t and "‮" not in t
    assert t == "evil]0;owned [2J titlegnp.exe31m ok"


def test_env_writes_are_atomic(tmp_path, monkeypatch):
    from vulnflow import bootstrap

    p = tmp_path / ".env"
    p.write_text("A=1\n")
    p.chmod(0o600)

    def boom(*a, **kw):
        raise OSError("disk full")

    monkeypatch.setattr(bootstrap.os, "fsync", boom)
    with pytest.raises(OSError):
        bootstrap.set_env_values(p, {"B": "2"})
    assert p.read_text() == "A=1\n"  # untouched, not truncated
    assert [f.name for f in tmp_path.iterdir()] == [".env"]  # no temp file left
    monkeypatch.undo()
    bootstrap.set_env_values(p, {"B": "2"})
    assert p.read_text() == "A=1\nB=2\n" and p.stat().st_mode & 0o777 == 0o600


# ------------------------------------------------------------ DT portfolio access control
def _acl_dt() -> FakeDT:
    dt = FakeDT(password=TEST_PW, force_change=False)
    upload = ["BOM_UPLOAD", "PROJECT_CREATION_UPLOAD"]
    for name, perms in (
        ("vulnflow", [*upload, "VIEW_PORTFOLIO", "VIEW_VULNERABILITY"]),
        ("vulnflow-maintenance", ["VIEW_PORTFOLIO", "VULNERABILITY_ANALYSIS"]),
        ("agent-web1", upload),
        ("agent-db1", upload),
        ("agent-mbp", upload),
        ("ci-myapp", upload),
        # DT's own default teams, and a team of people who only look
        ("Automation", ["BOM_UPLOAD", "VIEW_PORTFOLIO"]),
        ("Portfolio Managers", ["PORTFOLIO_MANAGEMENT", "VIEW_PORTFOLIO"]),
        ("Security", ["VIEW_PORTFOLIO", "VIEW_VULNERABILITY"]),
    ):
        dt.teams[name] = {
            "uuid": f"uuid-{name}",
            "name": name,
            "permissions": [{"name": x} for x in perms],
        }
    for i, (name, version) in enumerate(
        [
            ("host:web1", "debian-12"),
            ("host:web1", "debian-13"),
            ("host:db1", "pinned-1"),
            ("host:mbp", "macos-27"),
            ("container:nginx", "1.27"),  # from an agent before per-host versions: shared
            ("container:redis", "8.1+web1"),  # web1's own
            ("container:redis", "8.1+db9"),  # the same image on another host: not web1's
            ("code:myapp", "v1"),
            ("myapp", "v2.0"),
            ("net:router", "7.2"),
            ("miniflux-tui-py", "v0.8"),
        ]
    ):
        dt.projects.append({"uuid": f"p{i}", "name": name, "version": version})
    return dt


def test_dt_acl_maps_each_upload_team_to_its_own_projects(tmp_path):
    from vulnflow.bootstrap import dt_acl_sync, dt_admin_http
    from vulnflow.machines import acl_wanted

    _inv, m = load_estate(tmp_path)
    dt = _acl_dt()
    admin = dt_admin_http("http://dt", TEST_PW, transport=dt)
    res = dt_acl_sync(admin, acl_wanted(m, ["myapp"]))
    assert res.errors == [] and res.enabled == "turned on"
    # everyone who can't upload sees everything; upload teams (agents, CI, DT's Automation)
    # stay confined, or their keys could write every project again
    assert res.bypass == ["Portfolio Managers", "Security", "vulnflow", "vulnflow-maintenance"]
    bypass = {
        n for n, t in dt.teams.items() if {"name": "PORTFOLIO_ACCESS_CONTROL_BYPASS"} in t["permissions"]
    }
    assert not bypass & {"agent-web1", "agent-db1", "agent-mbp", "ci-myapp", "Automation"}
    owned: dict[str, set[str]] = {}
    names = {p["uuid"]: p["name"] for p in dt.projects}
    for team, project in dt.acl:
        owned.setdefault(team.removeprefix("uuid-"), set()).add(names[project])
    assert owned == {
        # web1: its host (every version), its code and, with the containers scan, containers
        "agent-web1": {"host:web1", "code:myapp", "container:nginx", "container:redis"},
        "agent-db1": {"host:db1"},  # no containers scan
        "agent-mbp": {"host:mbp"},
        "ci-myapp": {"myapp"},
    }
    assert sum(1 for t, p in dt.acl if t == "uuid-agent-web1" and names[p] == "host:web1") == 2
    versions = {p["uuid"]: p["version"] for p in dt.projects}
    web1_redis = {
        versions[p] for t, p in dt.acl if t == "uuid-agent-web1" and names[p] == "container:redis"
    }
    assert web1_redis == {"8.1+web1"}  # never another host's container project
    assert "agent-lone" in res.missing_teams  # in machines.toml, no team yet
    # bypass and mappings first, access control last: nothing loses its view meanwhile
    last_map = max(i for i, c in enumerate(dt.calls) if c == ("PUT", "api/v1/acl/mapping"))
    enable = dt.calls.index(("POST", "api/v1/configProperty"))
    assert enable > last_map
    assert dt.props[("access-management", "acl.enabled")] == "true"
    again = dt_acl_sync(admin, acl_wanted(m, ["myapp"]))
    assert again.mapped == [] and again.bypass == [] and again.enabled == "on"


def test_dt_acl_stays_off_without_the_glue_bypass(tmp_path):
    from vulnflow.bootstrap import dt_acl_sync, dt_admin_http
    from vulnflow.machines import acl_wanted

    _inv, m = load_estate(tmp_path)
    dt = _acl_dt()
    del dt.teams["vulnflow"]
    admin = dt_admin_http("http://dt", TEST_PW, transport=dt)
    res = dt_acl_sync(admin, acl_wanted(m, []))
    assert res.enabled.startswith("left off") and res.mapped
    assert dt.props[("access-management", "acl.enabled")] == "false"


def test_dt_acl_cli(tmp_path, monkeypatch, capsys):
    from vulnflow.__main__ import main

    inv_file = tmp_path / "inv.toml"
    inv_file.write_text(TEAMS_TOML, encoding="utf-8")
    mf = tmp_path / "machines.toml"
    mf.write_text(MACHINES_TOML, encoding="utf-8")
    dt = _acl_dt()
    monkeypatch.setattr("vulnflow.net.urllib_transport", dt)
    monkeypatch.setenv("DT_URL", "http://dt:8180")
    monkeypatch.setenv("DT_ADMIN_PASSWORD", TEST_PW)
    env_file = tmp_path / ".env"
    env_file.write_text("")
    args = ["--env-file", str(env_file), "--inventory", str(inv_file), "--machines", str(mf), "dt-acl"]
    assert main(args) == 0
    out = capsys.readouterr().out
    assert "map   agent-web1 -> host:web1@debian-13" in out
    assert "portfolio access control: turned on" in out
    del dt.teams["vulnflow"]
    dt.props[("access-management", "acl.enabled")] = "false"
    assert main(args) == 1  # dt-acl itself fails when access control stays off


# ------------------------------------------------------------- people's roles (#143)
ACCESS_TOML = """
[access.dev]
triager = ["group:vulnflow-dev", "alice@example.com"]
viewer = ["autogroup:member"]
admin = []

[access.soc]
members = ["group:soc"]

[access.config-admin]
members = ["bob@github"]

[access.admin]
members = ["group:vulnflow-admins"]
"""


def test_access_parses_roles_into_claims(tmp_path):
    _inv, m = load_estate(tmp_path, MACHINES_TOML + ACCESS_TOML)
    assert m.access == {
        "vulnflow-dev-triager": ["alice@example.com", "group:vulnflow-dev"],
        "vulnflow-dev-viewer": ["autogroup:member"],
        "vulnflow-soc": ["group:soc"],
        "vulnflow-config-admin": ["bob@github"],
        "vulnflow-admin": ["group:vulnflow-admins"],
    }  # an empty role grants nothing


@pytest.mark.parametrize(
    "bad",
    [
        '[access.nope]\nviewer = ["group:x"]\n',  # not a team
        '[access.dev]\nowner = ["group:x"]\n',  # not a role
        '[access.soc]\nviewer = ["group:x"]\n',  # cross-team entries take members
        '[access.admin]\nadmin = ["group:x"]\n',
        '[access.dev]\nviewer = ["tag:server"]\n',  # tagged nodes can't log in
        '[access.dev]\nviewer = "group:x"\n',  # not a list
        '[access.dev]\nviewer = ["*"]\n',
    ],
)
def test_access_is_strict(tmp_path, bad):
    with pytest.raises(SystemExit):
        load_estate(tmp_path, MACHINES_TOML + bad)


def test_access_policy_grants_one_per_claim(tmp_path, capsys):
    from vulnflow.__main__ import main
    from vulnflow.access import policy_grants

    _inv, m = load_estate(tmp_path, MACHINES_TOML + ACCESS_TOML)
    grants = policy_grants(m.access)
    assert [g["app"]["tailscale.com/cap/tsidp"][0]["extraClaims"]["groups"] for g in grants] == [
        ["vulnflow-admin"],
        ["vulnflow-config-admin"],
        ["vulnflow-dev-triager"],
        ["vulnflow-dev-viewer"],
        ["vulnflow-soc"],
    ]
    assert all(g["dst"] == ["tag:tsidp"] for g in grants)
    assert all(g["app"]["tailscale.com/cap/tsidp"][0]["includeInUserInfo"] for g in grants)
    inv_file = tmp_path / "inv.toml"
    mf = tmp_path / "m.toml"
    mf.write_text(MACHINES_TOML + ACCESS_TOML, encoding="utf-8")
    assert main(["--inventory", str(inv_file), "--machines", str(mf), "access-policy"]) == 0
    out = capsys.readouterr().out
    body = json.loads("\n".join(line for line in out.splitlines() if not line.startswith("//")))
    assert body == grants


# ------------------------------------------------------------ OpenCVE single sign-on (#143)
def test_oidc_clients_creates_the_secret_and_prints_the_entry(tmp_path, monkeypatch, capsys):
    from vulnflow.__main__ import main

    env_file = tmp_path / ".env"
    env_file.write_text("OPENCVE_OIDC_SECRET=\n")
    env_file.chmod(0o600)
    monkeypatch.setenv("OPENCVE_URL", "https://vf.example.ts.net:8480/")
    monkeypatch.setenv("VULNFLOW_WEB_URL", "https://vf.example.ts.net")
    for k in ("VULNFLOW_WEB_OIDC_SECRET", "VULNFLOW_WEB_SESSION_KEY"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("VULNFLOW_OIDC_ISSUER", "https://idp.example.ts.net")
    monkeypatch.delenv("OPENCVE_OIDC_SECRET", raising=False)
    assert main(["--env-file", str(env_file), "oidc-clients"]) == 0
    out = capsys.readouterr()
    written = dict(line.split("=", 1) for line in env_file.read_text().splitlines())
    for k in ("OPENCVE_OIDC_SECRET", "VULNFLOW_WEB_OIDC_SECRET", "VULNFLOW_WEB_SESSION_KEY"):
        assert re.fullmatch(r"[0-9a-f]{64}", written[k])
        assert written[k] not in out.out and written[k] not in out.err  # never printed
    assert json.loads(out.out) == [
        {
            "client_id": "opencve",
            "client_name": "OpenCVE (vulnflow)",
            "redirect_uris": ["https://vf.example.ts.net:8480/settings/oidc/tsidp/login/callback/"],
            "token_endpoint_auth_method": "client_secret_basic",
        },
        {
            "client_id": "vulnflow-web",
            "client_name": "vulnflow start page",
            "redirect_uris": ["https://vf.example.ts.net/auth/callback"],
            "token_endpoint_auth_method": "client_secret_basic",
        },
    ]
    for k, v in written.items():
        monkeypatch.setenv(k, v)
    assert main(["--env-file", str(env_file), "oidc-clients"]) == 0
    assert env_file.read_text().count("OPENCVE_OIDC_SECRET=") == 1  # kept, not replaced
    monkeypatch.setenv("OPENCVE_URL", "http://localhost")
    assert main(["--env-file", str(env_file), "oidc-clients"]) == 2


def _load_sso_adapter(monkeypatch):
    """stacks/opencve/vulnflow_sso.py with stand-ins for Django, allauth and OpenCVE."""
    import importlib.util
    import types

    class Immediate(Exception):
        pass

    class Membership:
        OWNER, ADMIN, MEMBER = "owner", "admin", "member"
        rows: ClassVar[list] = []

        def __init__(self, **kw):
            self.__dict__.update(kw)
            self.saved = 0

        def save(self, update_fields=None):
            self.saved += 1

        class objects:
            @staticmethod
            def get_or_create(user, organization, defaults):
                for m in Membership.rows:
                    if m.user is user and m.organization is organization:
                        return m, False
                m = Membership(user=user, organization=organization, **defaults)
                Membership.rows.append(m)
                return m, True

    org = object()

    class Organization:
        class objects:
            @staticmethod
            def filter(name):
                return types.SimpleNamespace(first=lambda: org if name == "vulnflow" else None)

    class BaseAdapter:
        def pre_social_login(self, request, sociallogin):
            pass

        def save_user(self, request, sociallogin, form=None):
            return sociallogin.user

    errors: list = []
    stubs = {
        "allauth": types.ModuleType("allauth"),
        "allauth.core": types.ModuleType("allauth.core"),
        "allauth.core.exceptions": types.SimpleNamespace(ImmediateHttpResponse=Immediate),
        "django": types.ModuleType("django"),
        "django.conf": types.SimpleNamespace(
            settings=types.SimpleNamespace(VULNFLOW_OPENCVE_ORG="vulnflow")
        ),
        "django.contrib": types.SimpleNamespace(
            messages=types.SimpleNamespace(error=lambda request, msg: errors.append(msg))
        ),
        "django.shortcuts": types.SimpleNamespace(redirect=lambda name: f"redirect:{name}"),
        "django.utils": types.SimpleNamespace(timezone=types.SimpleNamespace(now=lambda: "now")),
        "organizations": types.ModuleType("organizations"),
        "organizations.models": types.SimpleNamespace(Membership=Membership, Organization=Organization),
        "users": types.ModuleType("users"),
        "users.adapters": types.SimpleNamespace(SocialAccountAdapter=BaseAdapter),
    }
    for name, mod in stubs.items():
        monkeypatch.setitem(sys.modules, name, mod)
    spec = importlib.util.spec_from_file_location(
        "vulnflow_sso", ROOT / "stacks" / "opencve" / "vulnflow_sso.py"
    )
    assert spec and spec.loader
    sso = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sso)
    return sso, Membership, Immediate, org, errors


def test_opencve_sso_claims_and_roles(monkeypatch):
    sso, membership, immediate, org, errors = _load_sso_adapter(monkeypatch)
    import types

    assert sso.groups_claim({"userinfo": {"groups": ["vulnflow-admin", "other", "vulnflow-soc"]}}) == [
        "vulnflow-admin",
        "vulnflow-soc",
    ]
    assert sso.groups_claim({"id_token": {"groups": "[vulnflow-dev-viewer, x]"}}) == [
        "vulnflow-dev-viewer"
    ]
    assert sso.groups_claim({"userinfo": {"sub": "1"}}) == []
    assert sso.org_role(["vulnflow-admin", "vulnflow-soc"]) == "owner"
    assert sso.org_role(["vulnflow-dev-triager"]) == "member"
    assert sso.org_role([]) is None

    adapter = sso.SocialAccountAdapter()
    user = object()

    def login(groups, provider="tsidp", existing=False):
        account = types.SimpleNamespace(provider=provider, extra_data={"userinfo": {"groups": groups}})
        return types.SimpleNamespace(account=account, user=user, is_existing=existing)

    # sign-up only through tsidp and only with a vulnflow role
    assert adapter.is_open_for_signup(None, login(["vulnflow-soc"]))
    assert not adapter.is_open_for_signup(None, login([]))
    assert not adapter.is_open_for_signup(None, login(["vulnflow-soc"], provider="github"))
    # no role: refused, with a message
    with pytest.raises(immediate):
        adapter.pre_social_login(None, login(["someone-else"]))
    assert errors
    # first login creates the membership, later logins follow the claims (demotion too)
    adapter.save_user(None, login(["vulnflow-admin"]))
    assert [(m.user, m.organization, m.role) for m in membership.rows] == [(user, org, "owner")]
    adapter.pre_social_login(None, login(["vulnflow-dev-viewer"], existing=True))
    assert membership.rows[0].role == "member" and membership.rows[0].saved == 1
    adapter.pre_social_login(None, login(["vulnflow-dev-viewer"], provider="github", existing=True))
    assert len(membership.rows) == 1  # other providers are left to OpenCVE


def test_opencve_sso_settings_block(tmp_path):
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("no bash")
    conf = tmp_path / "upstream" / "opencve" / "web" / "opencve" / "conf"
    conf.mkdir(parents=True)
    (conf / ".env").write_text("OPENCVE_X=1\nVULNFLOW_OIDC_CLIENT_SECRET=old-wrong-name\n")
    (conf / "settings.py").write_text("from opencve.conf.base import *\n")
    # upstream's nginx template (v3.1.0 docker/conf/opencve.conf.template.example)
    nginx = tmp_path / "upstream" / "opencve" / "docker" / "conf" / "opencve.conf.template"
    nginx.parent.mkdir(parents=True)
    nginx.write_text(
        "server {\n    location / {\n        proxy_pass         http://webserver:8000;\n"
        "        proxy_set_header   Host $host;\n"
        "        proxy_set_header   X-Forwarded-Host $server_name;\n    }\n}\n"
    )
    secret = secrets.token_hex(32)
    script = f"""
set -euo pipefail
UP={tmp_path}/upstream OPENCVE_SETTINGS_CHANGED=0
warn() {{ echo "warn: $*" >&2; }}; log() {{ :; }}
eval "$(sed -n '/^set_kv() {{/,/^}}/p' {ROOT}/vulnflow.sh)"
eval "$(sed -n '/^OPENCVE_NGINX_CHANGED=0/,/^}}/p' {ROOT}/vulnflow.sh)"
eval "$(sed -n '/^OPENCVE_SSO=0/,/^# Resolve the tailnet name/p' {ROOT}/vulnflow.sh)"
die() {{ echo "die: $*" >&2; exit 3; }}; chat_installed() {{ return 1; }}; OPENCVE_LOCAL_PORT=80
eval "$(sed -n '/^ts_mode() {{/,/^# OpenCVE.s local settings.py/p' {ROOT}/vulnflow.sh)"
export VULNFLOW_OIDC_ISSUER=https://idp.example.ts.net OPENCVE_OIDC_SECRET={secret} OPENCVE_ORG=vulnflow
export OPENCVE_URL=https://h.example.ts.net:8480
opencve_set_origins h.example.ts.net
echo "changed=$OPENCVE_SETTINGS_CHANGED nginx=$OPENCVE_NGINX_CHANGED"
OPENCVE_SETTINGS_CHANGED=0 OPENCVE_NGINX_CHANGED=0; opencve_set_origins h.example.ts.net
echo "again=$OPENCVE_SETTINGS_CHANGED nginx=$OPENCVE_NGINX_CHANGED"
cp "$UP/opencve/web/opencve/conf/settings.py" "$UP/settings.with-sso"
OPENCVE_OIDC_SECRET=bad opencve_set_origins h.example.ts.net 2>&1 | grep -c "not set"
"""
    r = subprocess.run(  # noqa: S603 - fixed argv: bash and a script built here
        [bash, "-c", script], capture_output=True, text=True, check=True
    )
    out = r.stdout.split()
    assert out == ["changed=1", "nginx=1", "again=0", "nginx=0", "1"]
    # the Host header keeps its port, so allauth's callback is https://h...:8480/... (#143)
    assert "proxy_set_header   Host $http_host;" in nginx.read_text()
    assert "X-Forwarded-Host $server_name" in nginx.read_text()  # the rest unchanged
    # a bad value fails closed: the SSO settings go, the rest of the block stays
    assert "SOCIALACCOUNT" not in (conf / "settings.py").read_text()
    assert "WEB_BASE_URL" in (conf / "settings.py").read_text()
    settings_py = (tmp_path / "upstream" / "settings.with-sso").read_text()
    assert secret not in settings_py  # only in conf/.env (mode 600 upstream)
    # OpenCVE's base.py reads conf/.env with the prefix OPENCVE_ (env = environ.Env(...));
    # the key without it made settings.py raise and the webserver crash-loop (2026-11-30)
    cenv = (conf / ".env").read_text()
    assert f"OPENCVE_OIDC_CLIENT_SECRET={secret}" in cenv
    assert "VULNFLOW_OIDC_CLIENT_SECRET" not in cenv  # the old name is removed
    assert (conf / ".env").stat().st_mode & 0o777 == 0o600
    assert 'env.str("OIDC_CLIENT_SECRET", default="")' in settings_py
    assert 'ACCOUNT_DEFAULT_HTTP_PROTOCOL = "https"' in settings_py
    assert (
        "ENABLE_REGISTER = False" in settings_py
        and "SOCIALACCOUNT_EMAIL_AUTHENTICATION = False" in settings_py
    )
    compile(settings_py, "settings.py", "exec")


# ------------------------------------------------------------ tailnet modes (#142)
def _ts(script: str, env: dict[str, str] | None = None) -> list[str]:
    """Run vulnflow.sh's ts_* functions with a fake tailscale that records its calls."""
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("no bash")
    prelude = f"""
set -euo pipefail
die() {{ echo "DIE: $*"; exit 3; }}
chat_installed() {{ return 0; }}
tailscale() {{ echo "TS: $*" >>"$TSLOG"; }}
OPENCVE_LOCAL_PORT=80
eval "$(sed -n '/^ts_mode() {{/,/^# OpenCVE.s local settings.py/p' {ROOT}/vulnflow.sh)"
"""
    with tempfile.TemporaryDirectory() as d:
        log = Path(d) / "calls"
        log.touch()
        r = subprocess.run(  # noqa: S603 - fixed argv: bash and a script built here
            [bash, "-c", prelude + script],
            capture_output=True,
            text=True,
            env={"PATH": "/usr/bin:/bin", "TSLOG": str(log), **(env or {})},
        )
        return (r.stdout + r.stderr).splitlines() + log.read_text().splitlines()


def test_ts_ports_mode_is_unchanged():
    env = _ts("ts_env_values vf.tail1.ts.net")
    assert (
        "OPENCVE_URL=https://vf.tail1.ts.net:8480" in env
        and "DD_SITE_URL=https://vf.tail1.ts.net:8280" in env
    )
    assert "DT_PUBLIC_API_URL=https://vf.tail1.ts.net:8180" in env and "DT_PUBLIC_UI_URL=" in env
    on = _ts("ts_serve on")
    assert "TS: serve --bg --https=8480 http://127.0.0.1:80" in on
    assert not any("--service=" in x and "--bg" in x for x in on)
    assert "TS: serve drain svc:vulnflow-opencve" in on  # leftovers of the other mode go


def test_ts_services_mode():
    services = {"VULNFLOW_TS_MODE": "services"}
    env = _ts("ts_env_values vf.tail1.ts.net", services)
    assert "OPENCVE_URL=https://vulnflow-opencve.tail1.ts.net" in env
    assert "DT_PUBLIC_API_URL=https://vulnflow-dtrack-api.tail1.ts.net" in env
    assert "DT_PUBLIC_UI_URL=https://vulnflow-dtrack.tail1.ts.net" in env
    assert (
        "DD_CSRF_TRUSTED_ORIGINS=https://vulnflow-defectdojo.tail1.ts.net,http://localhost:8280" in env
    )
    assert "MM_SITE_URL=https://vulnflow-chat.tail1.ts.net" in env
    assert "VULNFLOW_WEB_URL=https://vf.tail1.ts.net" in env  # the start page stays on the node
    assert "VULNFLOW_AGENT_DT_URL=https://vf.tail1.ts.net:8180" in env  # agents keep their URL
    kept = _ts("ts_env_values vf.tail1.ts.net", {**services, "VULNFLOW_AGENT_DT_URL": "https://x:1"})
    assert not any(x.startswith("VULNFLOW_AGENT_DT_URL") for x in kept)  # an operator's value stays
    on = _ts("ts_serve on", services)
    assert "TS: serve --bg --https=443 http://127.0.0.1:8381" in on
    assert "TS: serve --bg --https=8180 http://127.0.0.1:8180" in on
    assert "TS: serve --bg --service=svc:vulnflow-opencve --https=443 http://127.0.0.1:80" in on
    assert "TS: serve --bg --service=svc:vulnflow-chat --https=443 http://127.0.0.1:8065" in on
    assert "TS: serve --https=8480 off" in on and "TS: serve --https=8181 off" in on  # ports mode gone
    assert "TS: serve --https=443 off" not in on and "TS: serve --https=8180 off" not in on
    off = _ts("ts_serve off", services)
    assert "TS: serve clear svc:vulnflow-dtrack" in off and "TS: serve --https=8480 off" in off


def test_ts_service_names_can_be_set_and_are_checked():
    env = _ts(
        "ts_env_values vf.tail1.ts.net",
        {"VULNFLOW_TS_MODE": "services", "VULNFLOW_TS_SVC_OPENCVE": "cve"},
    )
    assert "OPENCVE_URL=https://cve.tail1.ts.net" in env
    bad = _ts("ts_svc_name opencve", {"VULNFLOW_TS_SVC_OPENCVE": "Bad_Name"})
    assert any(x.startswith("DIE: VULNFLOW_TS_SVC_OPENCVE") for x in bad)
    assert any(
        x.startswith("DIE: VULNFLOW_TS_MODE") for x in _ts("ts_mode", {"VULNFLOW_TS_MODE": "hosts"})
    )


# ------------------------------------------------ triage from the start page (#198)
def _queue_portfolio() -> FakePortfolio:
    def finding(comp, vuln_id, state=""):
        return {
            "component": {"uuid": f"{comp}-1", "name": comp, "version": "1.0"},
            "vulnerability": {"uuid": f"V-{vuln_id}", "vulnId": vuln_id, "severity": "HIGH"},
            "analysis": {"state": state} if state else {},
        }

    def project(uuid, team):
        return {
            "uuid": uuid,
            "name": f"host:{uuid}",
            "version": "debian-13",
            "active": True,
            "tags": [{"name": f"team-{team}"}],
        }

    return FakePortfolio(
        [project("a", "dev"), project("b", "sysadm")],
        {
            "a": [
                finding("openssl", "CVE-2026-1"),
                finding("zlib", "CVE-2026-2", state="IN_TRIAGE"),
                finding("curl", "CVE-2026-3"),
            ],
            "b": [finding("openssl", "CVE-2026-1")],
        },
    )


def _request(**kw):
    from datetime import UTC, datetime

    from vulnflow.triagequeue import Request, new_id

    base = {
        "id": new_id(),
        "at": datetime(2026, 12, 1, 8, 0, tzinfo=UTC).isoformat(),
        "user": "alice@example.com",
        "groups": ["vulnflow-dev-triager"],
        "team": "dev",
        "project": "host:a",
        "project_version": "debian-13",
        "project_uuid": "a",
        "component": "openssl",
        "version": "1.0",
        "component_uuid": "openssl-1",
        "vuln_id": "CVE-2026-1",
        "vuln_uuid": "V-CVE-2026-1",
        "state": "NOT_AFFECTED",
        "justification": "CODE_NOT_REACHABLE",
        "reason": "the legacy provider is not loaded",
        "review_by": "2027-03-01",
    }
    return Request(**{**base, **kw})


def test_triage_queue_roles():
    from vulnflow.triagequeue import allowed_teams, visible_teams

    teams = ["dev", "devops", "sysadm"]
    assert allowed_teams(["vulnflow-dev-triager"], teams) == {"dev"}
    assert allowed_teams(["vulnflow-dev-admin", "vulnflow-sysadm-viewer"], teams) == {"dev"}
    assert allowed_teams(["vulnflow-admin"], teams) == set(teams)
    assert allowed_teams(["vulnflow-soc", "vulnflow-config-admin"], teams) == set()
    # a prefix of another team's claim is not that team's role
    assert visible_teams(["vulnflow-devops-viewer"], teams) == {"devops"}
    assert visible_teams(["vulnflow-soc"], teams) == set(teams)


def test_triage_queue_problems():
    from datetime import date

    from vulnflow.triagequeue import problems

    today, teams = date(2026, 12, 1), ["dev", "sysadm"]
    assert problems(_request(), teams, today) == []
    assert "a reason is required" in problems(_request(reason=" "), teams, today)
    assert any("no triager role" in p for p in problems(_request(team="sysadm"), teams, today))
    accept = _request(state="EXPLOITABLE", justification="", response="WILL_NOT_FIX", review_by="")
    assert problems(accept, teams, today) == ["an accepted risk needs a review date"]
    assert problems(_request(state="EXPLOITABLE", justification=""), teams, today) == [
        "an accepted risk needs Will Not Fix or Can Not Fix"
    ]
    assert problems(_request(review_by="2028-01-01"), teams, today) == [
        "the review date is more than a year ahead"
    ]
    assert problems(_request(review_by="2026-12-01"), teams, today) == [
        "the review date must be in the future"
    ]
    assert problems(_request(state="SUPPRESS"), teams, today)[0].startswith("state must be")


def test_triage_queue_applied_by_dt2dojo(inv, tmp_path):
    """The page queues; the round checks each request again, looks the finding up in DT and
    writes it through apply_ignores (ledger, comment with who decided), once."""
    from datetime import UTC, date, datetime

    from vulnflow.triage import outstanding
    from vulnflow.triagequeue import apply_requests, load, submit

    fake = _queue_portfolio()
    dt = DependencyTrack("http://dt", "k", transport=fake)
    queue, ledger = tmp_path / "triage-requests.jsonl", tmp_path / "ignored.jsonl"
    ok = _request()
    kept = _request(
        component="zlib", component_uuid="zlib-1", vuln_id="CVE-2026-2", vuln_uuid="V-CVE-2026-2"
    )
    other_team = _request(team="sysadm", project_uuid="b")  # alice triages dev only
    wrong_team = _request(component="curl", component_uuid="curl-1", vuln_uuid="V-CVE-2026-3",
                          team="sysadm", groups=["vulnflow-sysadm-triager"])  # fmt: skip
    gone = _request(vuln_uuid="V-CVE-2026-9", vuln_id="CVE-2026-9")
    old = _request(at=datetime(2026, 11, 1, tzinfo=UTC).isoformat())
    for r in (ok, kept, other_team, wrong_team, gone, old):
        submit(queue, r)
    when: dict[str, Any] = {"today": date(2026, 12, 1), "now": datetime(2026, 12, 1, 9, 0, tzinfo=UTC)}

    dry = apply_requests(inv, dt, queue, apply=False, ledger=ledger, **when)
    assert [c for c in fake.calls if c[0] != "GET"] == [] and not ledger.exists()
    assert all(not s.outcome for s in load(queue))  # a dry run records nothing
    assert len(dry.written) == 1 and dry.written[0].startswith("would write NOT_AFFECTED")

    rep = apply_requests(inv, dt, queue, ledger=ledger, **when)
    assert rep.errors == [] and len(rep.written) == 1 and len(rep.kept) == 1
    assert len(rep.refused) == 3 and len(rep.expired) == 1
    a = fake.analyses[("a", "openssl-1", "V-CVE-2026-1")]
    assert (a["analysisState"], a["analysisJustification"], a["isSuppressed"]) == (
        "NOT_AFFECTED",
        "CODE_NOT_REACHABLE",
        True,
    )
    assert a["analysisComments"][0]["comment"] == (
        "the legacy provider is not loaded; review by 2027-03-01; decided by alice@example.com; "
        "reviewed 2026-12-01 via vulnflow web"
    )
    assert ("b", "openssl-1", "V-CVE-2026-1") not in fake.analyses  # other team's: refused
    assert ("a", "curl-1", "V-CVE-2026-3") not in fake.analyses  # not sysadm's finding
    (logged,) = outstanding(ledger)
    assert (logged.project_uuid, logged.vuln_id) == ("a", "CVE-2026-1")  # unignore takes it back
    outcomes = {s.request.id: s.outcome for s in load(queue)}
    assert outcomes == {
        ok.id: "written",
        kept.id: "kept",
        other_team.id: "refused",
        wrong_team.id: "refused",
        gone.id: "refused",
        old.id: "expired",
    }
    # nothing pending any more: the next round does nothing
    puts = len([c for c in fake.calls if c[0] == "PUT"])
    again = apply_requests(inv, dt, queue, ledger=ledger, **when)
    assert again == type(again)() and len([c for c in fake.calls if c[0] == "PUT"]) == puts


def test_triage_queue_keeps_a_request_when_dt_is_unreachable(inv, tmp_path):
    from datetime import UTC, date, datetime

    from vulnflow.triagequeue import apply_requests, pending, submit

    class Down:
        def __call__(self, method, url, headers, body, timeout):
            raise OSError("connection refused")

    dt = DependencyTrack("http://dt", "k", transport=Down())
    queue = tmp_path / "triage-requests.jsonl"
    submit(queue, _request())
    when: dict[str, Any] = {"today": date(2026, 12, 1), "now": datetime(2026, 12, 1, 9, 0, tzinfo=UTC)}
    rep = apply_requests(inv, dt, queue, ledger=tmp_path / "ignored.jsonl", **when)
    assert rep.errors and rep.refused == [] and len(pending(queue)) == 1  # tried again next round


def test_triage_queue_file_is_shared_and_tolerant(tmp_path):
    from vulnflow.triagequeue import load, pending, record, submit

    queue = tmp_path / "triage-requests.jsonl"
    r = _request()
    submit(queue, r)
    with queue.open("a") as f:
        f.write("not json\n[1]\n" + json.dumps({"op": "request", "id": "x"}) + "\n")
    assert [p.id for p in pending(queue)] == [r.id]
    record(queue, r.id, "written", "NOT_AFFECTED")
    record(queue, r.id, "error", "a later line does not change the outcome")
    (s,) = load(queue)
    assert s.outcome == "written" and pending(queue) == []
    with pytest.raises(ValueError):
        record(queue, r.id, "maybe")


def test_dt2dojo_round_applies_the_queue(tmp_path):
    from vulnflow.jobs import dt_to_dojo
    from vulnflow.triagequeue import QUEUE_FILE

    text = (ROOT / "deploy" / "docker-compose.glue.yml").read_text(encoding="utf-8")
    dt2dojo = text[text.index("\n  dt2dojo:") : text.index("\nvolumes:")]
    assert f"      - ../data/{QUEUE_FILE}:/app/data/{QUEUE_FILE}\n" in dt2dojo
    web = text[text.index("\n  web:") : text.index("\n  dt2dojo:")]
    assert f"../data/{QUEUE_FILE}:/app/queue/{QUEUE_FILE}" in web
    assert f"VULNFLOW_TRIAGE_QUEUE: /app/queue/{QUEUE_FILE}" in web
    assert "DT_MAINTENANCE_API_KEY" not in web and "DT_API_KEY:" not in web
    sh = (ROOT / "vulnflow.sh").read_text(encoding="utf-8")
    body = sh[sh.index("glue_compose() {") : sh.index("\n}\n", sh.index("glue_compose() {"))]
    assert f": >data/{QUEUE_FILE}" in body and f"chmod 660 data/{QUEUE_FILE}" in body
    assert "triagequeue.apply_requests" in (dt_to_dojo.__doc__ or "")


def test_finding_watch_links_to_the_triage_view():
    from vulnflow.findwatch import ChatLinks
    from vulnflow.ranking import Ranked

    r = Ranked("dev", "host:a", "", "openssl", "1.0", "GHSA-ab/cd", "HIGH", 2, "P2")
    assert ChatLinks(triage="https://vf.example.ts.net/").for_finding(r) == (
        " · [Triage](https://vf.example.ts.net/triage?q=GHSA-ab%2Fcd)"
    )
    assert ChatLinks().for_finding(r) == ""


# ---- needs action and patch speed (#209) ------------------------------------------------------


def _report_fixes(rows=None):
    from vulnflow.fixes import FixLookup, group_fixes

    t = FakeTransport({"GET /api/v1/vulnerability/source/": _patched_versions})
    lookup = FixLookup(DependencyTrack("http://dt", "k", transport=t), _FakeTracker())
    return group_fixes(_fix_rows() if rows is None else rows, lookup, lambda r: r.kev)


def test_needs_action_section_lists_urgent_fixes_and_urgent_without_fix():
    """#209: the report starts with the fixes that close a P1/P2 or KEV finding and the
    P1/P2/KEV findings no fix closes; the long tail is one line each."""
    from dataclasses import replace

    from vulnflow import report as rp

    rows = []
    for r in _fix_rows():
        if r.vuln_id == "DEBIAN-CVE-2026-2":
            r = replace(r, tier=1)  # waits for Debian: counted, not listed
        elif r.vuln_id == "DEBIAN-CVE-2026-4":
            r = replace(r, tier=2)  # the tracker couldn't classify it: listed
        elif r.vuln_id == "CVE-2026-9":
            r = replace(r, kev=True)  # nothing recorded, but KEV
        elif r.vuln_id == "DEBIAN-CVE-2026-3":
            r = replace(r, tier=1)  # Debian says fixed: debian-auto closes it, not listed
        rows.append(r)
    fx = _report_fixes(rows)
    assert [g.title for g in fx.needs_action()] == ["github.com/go-jose/go-jose/v4 v4.1.5 -> 4.1.6"]
    unfixed = fx.urgent_without_fix(lambda r: r.kev)
    assert sorted(r.vuln_id for r in unfixed) == ["CVE-2026-9", "DEBIAN-CVE-2026-4"]
    assert fx.urgent_waiting_for_debian(lambda r: r.kev) == 1
    kev_too = fx.urgent_without_fix(lambda r: r.kev or r.vuln_id == "DEBIAN-CVE-2026-2")
    assert "DEBIAN-CVE-2026-2" in {r.vuln_id for r in kev_too}  # KEV: listed after all

    s = rp.needs_action_section(fx, lambda r: r.kev, tracker_age=3.0)
    text = s.text()
    assert s.title == "Needs action" and not s.notable
    assert text.startswith("**1** fix(es) close a P1/P2 or KEV finding; **2** P1/P2 or KEV")
    assert "**P2** | KEV | 2 | `github.com/go-jose/go-jose/v4 v4.1.5 -> 4.1.6`" in text
    assert "libxml2 (trixie)" not in text and "rebuild the image" not in text
    lines = text.splitlines()
    kev_row = next(i for i, x in enumerate(lines) if "`CVE-2026-9`" in x)
    p1_row = next(i for i, x in enumerate(lines) if "`DEBIAN-CVE-2026-4`" in x)
    assert kev_row < p1_row  # KEV first
    assert "| KEV | `CVE-2026-9` | `thing` 1.0 | host:web1 | sysadm" in text
    assert "5 finding(s) closed by 2 lower-priority fix(es) (`vulnflow fixes`)" in text
    assert "1 Debian has no fix yet (1 P1/P2)" in text and "Debian tracker data is 3 days old." in text
    assert "`DEBIAN-CVE-2026-2`" not in text

    # `fixes` (CLI and TUI tab) heads the two parts
    from vulnflow.fixes import text_lines

    out = text_lines(fx)
    assert out[1] == "Needs action (1: closes a P1/P2 or KEV finding):"
    assert "Lower priority (P3/P4):" in out and out.index("Lower priority (P3/P4):") == 4


def test_findings_section_counts_new_debian_no_fix_instead_of_listing():
    from vulnflow import report as rp

    def of(component, vuln, severity="HIGH"):
        return rp.OpenFinding("sysadm", "host:web1", "", component, "1.0", vuln, severity)

    current = {
        f.key: f
        for f in (of("libxml2", "CVE-2026-1"), of("sudo", "CVE-2026-2"), of("curl", "CVE-2026-3"))
    }
    quiet = {k for k, f in current.items() if f.component in ("libxml2", "curl")}
    s = rp.findings_section({}, current, {"CVE-2026-3"}, weekly=False, quiet=quiet)
    text = s.text()
    assert (
        "**2** new P1/P2, critical, high or KEV (and 1 that wait for a Debian fix, not listed)." in text
    )
    assert "`CVE-2026-2`" in text and "`CVE-2026-3`" in text  # KEV stays listed
    assert "`CVE-2026-1`" not in text and s.notable
    only_quiet = {k: f for k, f in current.items() if f.component == "libxml2"}
    s = rp.findings_section({}, only_quiet, set(), weekly=False, quiet=quiet)
    assert not s.notable  # a quiet daily isn't sent for it


def test_patch_speed_ages_fixes_and_times_kev_findings():
    from datetime import date, timedelta

    from vulnflow import report as rp

    fx = _report_fixes()
    current = {
        f.key: f
        for f in (
            rp.OpenFinding(
                r.team, r.project, r.project_version, r.component, r.version, r.vuln_id, r.severity
            )
            for r in _fix_rows()
        )
    }
    kev = {"GHSA-C"}
    d1 = date(2026, 12, 1)
    cad = rp.update_cadence(None, fx, current, kev, d1)
    assert cad["since"] == "2026-12-01" and len(cad["fixes"]) == 3 and len(cad["kev_open"]) == 2
    assert set(cad["fixes"]) == {
        "dependency|github.com/go-jose/go-jose/v4 v4.1.5",
        "image|container:app@1",
        "package|libxml2 (trixie)",
    }  # what it changes, not the fix version: a newer fix keeps the age

    # a week later the KEV finding on web2 is gone (updated, or closed in triage)
    d8 = d1 + timedelta(days=7)
    gone = next(k for k in current if k.startswith("sysadm|host:web2|github.com/go-jose"))
    later = {k: f for k, f in current.items() if k != gone}
    cad = rp.update_cadence(json.loads(json.dumps(cad)), fx, later, kev, d8)
    assert cad["since"] == "2026-12-01" and cad["fixes"]["image|container:app@1"] == "2026-12-01"
    assert cad["kev_closed"] == [["sysadm", 7, "2026-12-08"]] and len(cad["kev_open"]) == 1

    s = rp.cadence_section(cad, fx, later, d8)
    assert s.title == "Patch speed" and "since 2026-12-01" in s.text()
    table = next(b for b in s.blocks if isinstance(b, rp.Table))
    assert table.rows == [
        ["dev", "7 d", "0 of 1", "0", "-", "0", "0", "0", "0"],
        ["sysadm", "7 d", "0 of 2", "1 (oldest 7 d)", "1: median 7 d, max 7 d", "1", "1", "0", "0"],
    ]
    # a lookup that failed keeps the fixes it didn't see (their ages don't restart)
    partial = rp.Fixes(fx.groups[:1], {}, ["GITHUB/GHSA-a: 500"])
    assert rp.update_cadence(cad, partial, later, kev, d8)["fixes"] == cad["fixes"]
    assert set(rp.update_cadence(cad, rp.Fixes(fx.groups[:1], {}, []), later, kev, d8)["fixes"]) == {
        fx.groups[0].key
    }
    # closed KEV findings older than the window drop out
    cad = rp.update_cadence(cad, fx, later, kev, d8 + timedelta(days=rp.KEV_WINDOW_DAYS))
    assert cad["kev_closed"] == []


def test_priorities_defaults_to_what_needs_action(tmp_path, monkeypatch, capsys):
    from vulnflow.__main__ import main

    vuln = {"uuid": "V-1", "vulnId": "GHSA-x", "source": "GITHUB", "severity": "LOW"}
    comp = {"uuid": "c1", "name": "undici", "version": "6.0.0", "purl": "pkg:npm/undici@6.0.0"}
    project = {"uuid": "p1", "name": "container:app", "version": "1", "active": True,
               "tags": [{"name": "team-dev"}]}  # fmt: skip
    fake = FakePortfolio([project], {"p1": [{"component": comp, "vulnerability": vuln, "analysis": {}}]})
    monkeypatch.setattr(
        "vulnflow.__main__._dtrack",
        lambda required=False: DependencyTrack("http://dt", "k", transport=fake),
    )
    env_file = tmp_path / ".env"
    env_file.write_text("")
    args = ["--env-file", str(env_file), "--inventory", str(INV), "--data-dir", str(tmp_path)]
    assert main([*args, "priorities", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []  # a low on an image: not P1/P2
    assert main([*args, "priorities"]) == 0
    assert "P3-P4 not shown: --all lists them" in capsys.readouterr().err
    assert main([*args, "priorities", "--all", "--json"]) == 0
    assert [r["vuln_id"] for r in json.loads(capsys.readouterr().out)] == ["GHSA-x"]


def test_tui_opens_on_what_needs_action():
    from vulnflow import tui

    app = tui.App(
        tui.Sources(
            findings=lambda: (_fix_rows(), []),
            alerts=lambda: [],
            hosts=lambda w: [],
            updates=lambda: [],
            details=lambda r: [],
            write=None,
        )
    )
    app.reload()
    assert app.max_tier == 2
    shown = (
        app.visible() if not app.showing_groups else [r for g in app.visible_groups() for r in g.rows]
    )
    assert [r.vuln_id for r in shown] == ["GHSA-c"]  # the P2 on web1; P3 and unranked wait
    scr = FakeScreen([])
    app.draw(scr)
    assert "tier=<=P2 (p: more)" in scr.lines[1]
    app.handle(scr, ord("p"))
    app.handle(scr, ord("p"))
    assert app.max_tier == 0


# ---- Go reachability with govulncheck (#211) ----------------------------------------------


def _govulndb_zip(extra: dict[str, bytes] | None = None) -> bytes:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index/db.json", '{"modified": "2026-11-24T15:56:00Z"}')
        zf.writestr("index/modules.json", "[]")
        zf.writestr("ID/GO-2021-0113.json", "{}")
        for name, data in (extra or {}).items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_agent_govulndb_unpacks_only_the_database_and_caches_a_day(tmp_path):
    agent = load_agent()
    evil = {"../evil.json": b"x", "/abs.json": b"x", "ID/../../up.json": b"x", "README": b"x"}
    agent.unpack_govulndb(_govulndb_zip(evil), tmp_path / "db")
    files = sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*") if p.is_file())
    assert files == ["db/ID/GO-2021-0113.json", "db/index/db.json", "db/index/modules.json"]
    import io
    import zipfile

    empty = io.BytesIO()
    zipfile.ZipFile(empty, "w").close()
    with pytest.raises(agent.ScanError, match=r"no index/db\.json"):
        agent.unpack_govulndb(empty.getvalue(), tmp_path / "x")
    with pytest.raises(agent.ScanError):
        agent.unpack_govulndb(b"not a zip", tmp_path / "y")

    cache = tmp_path / "cache"
    fetched = []

    def fetch(url):
        fetched.append(url)
        return _govulndb_zip()

    db = agent.govulndb(cache, 1000.0, fetch)
    assert (db / "index" / "db.json").is_file() and fetched == [agent.GOVULNDB_URL]
    import os

    os.utime(cache / "govulndb.fetched", (1000, 1000))
    assert agent.govulndb(cache, 2000.0, fetch) == db and len(fetched) == 1  # within a day

    def down(url):
        raise agent.ScanError("offline")

    later = 1000.0 + agent.GOVULNDB_MAX_AGE + 1
    assert agent.govulndb(cache, later, down) == db  # stale, but better than none
    with pytest.raises(agent.ScanError, match="offline"):
        agent.govulndb(tmp_path / "fresh-cache", later, down)


def _govulncheck_out(findings: list[tuple[str, str, str, str]]) -> str:
    """govulncheck -json output (v1.10.0's shape, indented objects one after the other):
    findings are (osv, module, package, function); "" leaves the field out."""
    msgs: list[dict] = [
        {"config": {"scanner_version": "v1.10.0", "db_last_modified": "2026-11-24T15:56:00Z"}},
        {"osv": {"id": "GO-2021-0113", "aliases": ["CVE-2021-38561", "GHSA-ppp9-7jff-5vj2"]}},
        {"osv": {"id": "GO-2022-1059", "aliases": ["CVE-2022-32149"]}},
        {"osv": {"id": "GO-2020-0015", "aliases": []}},
    ]
    for vid, module, package, function in findings:
        version = "v1.24.4" if module == "stdlib" else "v0.3.0"
        t = {"module": module, "version": version}
        t |= {"package": package} if package else {}
        t |= {"function": function} if function else {}
        msgs.append({"finding": {"osv": vid, "fixed_version": "v0.3.7", "trace": [t]}})
    return "\n".join(json.dumps(m, indent=2) for m in msgs)


def test_agent_go_reachability_per_module_across_binaries(tmp_path, monkeypatch):
    """Each Go binary is checked once; a module gets the highest level over the binaries
    that carry it, and none at all when one of them couldn't be checked."""
    agent = load_agent()
    text = "golang.org/x/text"
    a, b, c = (tmp_path / n for n in ("a", "b", "c"))
    for f in (a, b, c):
        f.write_bytes(b"\x7fELF")

    def comp(name, version, path):
        loc = {"name": "syft:location:0:path", "value": str(path).lstrip("/")}
        return {
            "name": name,
            "version": version,
            "purl": f"pkg:golang/{name}@{version}",
            "properties": [loc],
        }

    docs = [
        {"components": [comp(text, "v0.3.0", a), comp("stdlib", "go1.24.4", a)]},
        {"components": [comp(text, "v0.3.0", b)]},
        {"components": [comp("golang.org/x/net", "v0.1.0", c)]},
        {"components": [{"name": "curl", "version": "8", "purl": "pkg:deb/debian/curl@8"}]},
    ]
    outs = {
        str(a): _govulncheck_out(
            [
                ("GO-2021-0113", text, "", ""),
                ("GO-2021-0113", text, f"{text}/language", ""),
                ("GO-2022-1059", text, "", ""),
                ("GO-2020-0015", text, "", ""),
            ]
        ),
        str(b): _govulncheck_out(
            [
                ("GO-2021-0113", text, "", ""),
                ("GO-2021-0113", text, f"{text}/language", "Parse"),  # reachable in b
                ("GO-2022-1059", text, "", ""),
                ("GO-2022-1059", text, f"{text}/language", ""),
            ]
        ),
    }
    calls = []

    def fake_run(argv, timeout=0, **kw):
        calls.append(argv)
        if argv[-1] == str(c):
            return 1, "", "govulncheck: not a Go binary"
        return 0, outs[argv[-1]], ""

    monkeypatch.setattr(agent, "run", fake_run)
    db = tmp_path / "db"
    verdicts, notes = agent.go_reachability(docs, "/usr/local/bin/govulncheck", db)
    assert [x[:5] for x in calls] == [
        ["/usr/local/bin/govulncheck", "-mode=binary", "-json", "-db", db.as_uri()]
    ] * 3
    assert notes == [f"govulncheck {c}: exit 1: govulncheck: not a Go binary"]
    assert verdicts == {
        (text, "0.3.0"): {
            "scanned": "v1.10.0 db 2026-11-24",
            "GO-2021-0113": ["symbol", f"{text}/language.Parse", "CVE-2021-38561,GHSA-ppp9-7jff-5vj2"],
            "GO-2022-1059": ["package", f"{text}/language", "CVE-2022-32149"],
            "GO-2020-0015": ["module", text, ""],
        },
        ("stdlib", "1.24.4"): {"scanned": "v1.10.0 db 2026-11-24"},  # checked, nothing affected
    }  # x/net is left out: its only binary failed

    sbom = agent.merge_boms(docs)
    assert agent.add_go_reachability(sbom, verdicts) == 2
    props = {
        p["name"]: p["value"]
        for p in sbom["components"][0]["properties"]
        if p["name"].startswith("vulnflow:")
    }
    assert props == {
        "vulnflow:govulncheck:scanned": "v1.10.0 db 2026-11-24",
        "vulnflow:govulncheck:GO-2020-0015": f"module {text}",
        "vulnflow:govulncheck:GO-2021-0113": (
            f"symbol {text}/language.Parse CVE-2021-38561,GHSA-ppp9-7jff-5vj2"
        ),
        "vulnflow:govulncheck:GO-2022-1059": f"package {text}/language CVE-2022-32149",
    }

    # a missing govulncheck or database is a note, the SBOM still goes out
    assert agent.go_check({"govulncheck": str(tmp_path / "none")}, docs, sbom) == [
        f"govulncheck {tmp_path / 'none'} not found"
    ]


def test_agent_config_carries_govulncheck_for_the_host_project(tmp_path):
    from vulnflow.machines import agent_config

    text = MACHINES_TOML.replace(
        'version = "pinned-1"', 'version = "pinned-1"\ngovulncheck = "/usr/local/bin/govulncheck"'
    )
    inv, m = load_estate(tmp_path, text)
    assert m.hosts["db1"].govulncheck == "/usr/local/bin/govulncheck"
    url = "https://vf.tail1.ts.net:8180"
    assert agent_config(m.hosts["db1"], m, inv, url)["govulncheck"] == "/usr/local/bin/govulncheck"
    assert "govulncheck" not in agent_config(m.hosts["web1"], m, inv, url)  # off by default
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps(agent_config(m.hosts["db1"], m, inv, url) | {"govulncheck": "bin/x"}))
    with pytest.raises(SystemExit, match="absolute path"):
        load_agent().load_config(cfg)


def test_go_reach_closes_unreachable_and_reopens_when_reachable(inv, tmp_path):
    """#211: module level -> CODE_NOT_PRESENT, package level -> CODE_NOT_REACHABLE, symbol
    stays open; matched by id or alias; a later scan that says reachable opens it again."""
    from datetime import date

    from vulnflow.goreach import reach

    def uid(comp):
        return "c-" + comp.replace("/", "_")

    def finding(comp, vid, aliases=(), purl=None):
        return {"component": {"uuid": uid(comp), "name": comp, "version": "v0.3.0",
                              "purl": purl or f"pkg:golang/{comp}@v0.3.0"},
                "vulnerability": {"uuid": f"v-{vid}", "vulnId": vid,
                                  "aliases": [{"cveId": a} for a in aliases]},
                "analysis": {}}  # fmt: skip

    text = "golang.org/x/text"
    projects = [{"uuid": "p1", "name": "host:web1", "version": "debian-13", "active": True,
                 "tags": [{"name": "team-sysadm"}]}]  # fmt: skip
    findings = {
        "p1": [
            finding(text, "GO-2020-0015"),  # module level: not present
            finding(text, "GHSA-69ch-w2m2-3vjp"),  # package level, by the advisory's alias
            finding(text, "CVE-2021-38561"),  # symbol: reachable, stays open
            finding(text, "GO-2099-0001"),  # govulncheck says nothing: stays open
            finding("golang.org/x/net", "GO-2020-0015"),  # no properties
            finding("curl", "GO-2020-0015", purl="pkg:deb/debian/curl@8"),  # not Go
        ]
    }

    def prop(name, value):
        return {"groupName": "vulnflow", "propertyName": f"govulncheck:{name}", "propertyValue": value}

    props: dict[str, Any] = {
        uid(text): [
            prop("scanned", "v1.10.0 db 2026-11-24"),
            prop("GO-2020-0015", f"module {text}"),
            prop("GO-2022-1059", f"package {text}/language CVE-2022-32149,GHSA-69ch-w2m2-3vjp"),
            prop("GO-2021-0113", f"symbol {text}/language.Parse CVE-2021-38561,GHSA-ppp9-7jff-5vj2"),
            {"groupName": "syft", "propertyName": "location:0:path", "propertyValue": "usr/bin/x"},
        ]
    }
    fake = FakePortfolio(projects, findings, props)
    dt = DependencyTrack("http://dt", "k", transport=fake)
    ledger = tmp_path / "ignored.jsonl"
    today = date(2026, 12, 2)
    agents = {"host:web1"}

    def ours(name, version):  # machines.agent_project
        return name in agents

    # without machines.toml nothing is an agent's: SBOM properties decide nothing
    assert reach(inv, dt, ledger=ledger, today=today).written == []
    fake.calls.clear()

    dry = reach(inv, dt, trusted=ours, ledger=ledger, today=today)
    assert dry.errors == [] and dry.written == [
        f"sysadm/host:web1@debian-13: {text} GO-2020-0015 <- NOT_AFFECTED (CODE_NOT_PRESENT)",
        f"sysadm/host:web1@debian-13: {text} GHSA-69ch-w2m2-3vjp <- NOT_AFFECTED (CODE_NOT_REACHABLE)",
    ]
    assert not ledger.exists() and [c for c in fake.calls if c[0] == "PUT"] == []
    assert [c[1] for c in fake.calls if c[1].endswith("/property")] == [  # once per Go component
        f"api/v1/component/{uid(text)}/property",
        f"api/v1/component/{uid('golang.org/x/net')}/property",
    ]

    rep = reach(inv, dt, trusted=ours, apply=True, ledger=ledger, today=today)
    assert rep.errors == [] and len(rep.written) == 2 and rep.reopened == []
    a = fake.analyses[("p1", uid(text), "v-GO-2020-0015")]
    assert (a["analysisState"], a["analysisJustification"]) == ("NOT_AFFECTED", "CODE_NOT_PRESENT")
    assert a["analysisComments"][0]["comment"] == (
        f"govulncheck v1.10.0 db 2026-11-24: GO-2020-0015 no vulnerable package of {text} is in the "
        "binary; automatic, dt2dojo; reviewed 2026-12-02 via vulnflow"
    )
    b = fake.analyses[("p1", uid(text), "v-GHSA-69ch-w2m2-3vjp")]
    assert b["analysisJustification"] == "CODE_NOT_REACHABLE" and b["isSuppressed"]
    assert ("p1", uid(text), "v-CVE-2021-38561") not in fake.analyses
    assert (
        reach(inv, dt, trusted=ours, apply=True, ledger=ledger, today=today).written == []
    )  # suppressed now

    # the binary was rebuilt and now calls the function: open again
    props[uid(text)][2] = prop(
        "GO-2022-1059", f"symbol {text}/language.Parse CVE-2022-32149,GHSA-69ch-w2m2-3vjp"
    )
    again = reach(inv, dt, trusted=ours, ledger=ledger, today=today)
    assert again.reopened == [
        f"sysadm/host:web1@debian-13: {text} GHSA-69ch-w2m2-3vjp <- reachable now: open again"
    ]
    rep = reach(inv, dt, trusted=ours, apply=True, ledger=ledger, today=today)
    assert rep.errors == [] and len(rep.reopened) == 1
    b = fake.analyses[("p1", uid(text), "v-GHSA-69ch-w2m2-3vjp")]
    assert not b["isSuppressed"]
    assert fake.analyses[("p1", uid(text), "v-GO-2020-0015")]["isSuppressed"]  # untouched
    assert (
        reach(inv, dt, trusted=ours, apply=True, ledger=ledger, today=today).reopened == []
    )  # done once

    # the agent couldn't check every binary with the module any more: no `scanned`, so
    # the closure has no evidence left (audit 2026-12-08, finding 3)
    saved = list(props[uid(text)])
    props[uid(text)] = [x for x in saved if x["propertyName"] != "govulncheck:scanned"]
    assert reach(inv, dt, trusted=ours, ledger=ledger, today=today).reopened == [
        f"sysadm/host:web1@debian-13: {text} GO-2020-0015 <- no govulncheck result any more: open again"
    ]
    # a DT error or a component replaced mid-round is no answer: nothing reopened
    props[uid(text)] = None  # FakePortfolio: 404, replaced by an upload mid-round
    assert reach(inv, dt, trusted=ours, ledger=ledger, today=today).reopened == []
    props[uid(text)] = saved
    # no longer an agent's project (taken out of machines.toml): open again
    agents.clear()
    gone = reach(inv, dt, trusted=ours, ledger=ledger, today=today)
    assert gone.reopened == [
        f"sysadm/host:web1@debian-13: {text} GO-2020-0015 <- not an agent's project: open again"
    ]
    assert gone.written == []


# ---- VEX (#212) ------------------------------------------------------------------------------


def _vex_portfolio():
    """One image project with three decided findings (one by vulnflow's own ledger comment,
    one accepted risk, one false positive), one open, one in another project."""

    def f(comp, version, purl, vid, source="GITHUB", aliases=()):
        return {
            "component": {"uuid": f"c-{comp}", "name": comp, "version": version, "purl": purl},
            "vulnerability": {"uuid": f"v-{vid}", "vulnId": vid, "source": source,
                              "aliases": [{"cveId": a} for a in aliases]},
            "analysis": {},
        }  # fmt: skip

    text = "golang.org/x/text"
    projects = [
        {
            "uuid": "p1",
            "name": "container:app",
            "version": "1.2",
            "active": True,
            "tags": [{"name": "team-dev"}],
        },
        {
            "uuid": "p2",
            "name": "container:app",
            "version": "1.1",
            "active": True,
            "tags": [{"name": "team-dev"}],
        },
    ]
    findings = {
        "p1": [
            f(
                text,
                "v0.3.0",
                f"pkg:golang/{text}@v0.3.0",
                "GHSA-69ch-w2m2-3vjp",
                aliases=["CVE-2022-32149"],
            ),
            f(
                text,
                "v0.3.0",
                f"pkg:golang/{text}@v0.3.0",
                "GO-2020-0015",
                "OSV",
                aliases=["CVE-2020-14040"],
            ),
            f("zstd-safe", "7.2.4", "pkg:cargo/zstd-safe@7.2.4", "RUSTSEC-2026-0001", "OSV"),
            f(
                "stdlib",
                "go1.24.4",
                "pkg:golang/stdlib@go1.24.4",
                "GO-2025-3956",
                "OSV",
                aliases=["CVE-2025-47906"],
            ),
            f(
                "libxml2",
                "2.9.14",
                "pkg:deb/debian/libxml2@2.9.14?distro=debian-13",
                "CVE-2026-1",
                "NVD",
            ),
        ],
        "p2": [],
    }
    fake = FakePortfolio(projects, findings)
    dt = DependencyTrack("http://dt", "k", transport=fake)

    def decide(comp, vid, state, comments, justification=None, response=None):
        fake.analyses[("p1", f"c-{comp}", f"v-{vid}")] = {
            "analysisState": state,
            "analysisJustification": justification,
            "analysisResponse": response,
            "isSuppressed": state != "EXPLOITABLE",
            "analysisComments": [{"comment": c} for c in comments],
        }
        for x in findings["p1"]:
            if (x["component"]["uuid"], x["vulnerability"]["uuid"]) == (f"c-{comp}", f"v-{vid}"):
                x["analysis"] = {"state": state, "isSuppressed": state != "EXPLOITABLE"}

    decide(
        text, "GO-2020-0015", "NOT_AFFECTED",
        ["Analysis: NOT_SET → NOT_AFFECTED",
         "govulncheck v1.10.0 db 2026-11-24: GO-2020-0015 no vulnerable package of golang.org/x/text "
         "is in the binary; automatic, dt2dojo; reviewed 2026-12-02 via vulnflow"],
        "CODE_NOT_PRESENT",
    )  # fmt: skip
    decide(
        "zstd-safe", "RUSTSEC-2026-0001", "EXPLOITABLE",
        ["accepted: no fixed uv release yet; review by 2027-02-01; reviewed 2026-12-02 via vulnflow"],
        response="CAN_NOT_FIX",
    )  # fmt: skip
    decide("libxml2", "CVE-2026-1", "FALSE_POSITIVE", ["  not the  libxml2 we ship  "])
    return fake, dt


def test_vex_export_writes_our_decisions_with_their_reasons(inv):
    import uuid

    from vulnflow import vex

    fake, dt = _vex_portfolio()
    found = vex.find_projects(inv, dt, "container:app@1.2")
    assert [(t, p.uuid) for t, p in found] == [("dev", "p1")]
    assert [p.uuid for _, p in vex.find_projects(inv, dt, "container:app")] == ["p1", "p2"]
    doc = vex.export_project(dt, found[0][1], "2026-12-02T12:00:00Z")
    serial = uuid.uuid5(uuid.NAMESPACE_URL, "vulnflow:vex:p1:2026-12-02T12:00:00Z")
    project = {"type": "application", "bom-ref": "project", "name": "container:app", "version": "1.2"}
    reason = (
        "govulncheck v1.10.0 db 2026-11-24: GO-2020-0015 no vulnerable package of golang.org/x/text "
        "is in the binary; automatic, dt2dojo; reviewed 2026-12-02 via vulnflow"
    )
    assert doc == {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-02T12:00:00Z",
            "tools": {"components": [{"type": "application", "name": "vulnflow"}]},
            "component": project,
        },
        "components": [
            {"type": "library", "bom-ref": "dt:c-golang.org/x/text", "name": "golang.org/x/text",
             "version": "v0.3.0", "purl": "pkg:golang/golang.org/x/text@v0.3.0"},
            {"type": "library", "bom-ref": "dt:c-libxml2", "name": "libxml2", "version": "2.9.14",
             "purl": "pkg:deb/debian/libxml2@2.9.14?distro=debian-13"},
            {"type": "library", "bom-ref": "dt:c-zstd-safe", "name": "zstd-safe", "version": "7.2.4",
             "purl": "pkg:cargo/zstd-safe@7.2.4"},
        ],
        "vulnerabilities": [
            {"id": "CVE-2026-1", "source": {"name": "NVD"},
             "analysis": {"state": "false_positive", "detail": "not the libxml2 we ship"},
             "affects": [{"ref": "dt:c-libxml2"}]},
            {"id": "GO-2020-0015", "source": {"name": "OSV"},
             "analysis": {"state": "not_affected", "justification": "code_not_present",
                          "detail": reason},
             "affects": [{"ref": "dt:c-golang.org/x/text"}]},
            {"id": "RUSTSEC-2026-0001", "source": {"name": "OSV"},
             "analysis": {"state": "exploitable", "response": ["can_not_fix"],
                          "detail": "accepted: no fixed uv release yet; review by 2027-02-01; reviewed "
                                    "2026-12-02 via vulnflow"},
             "affects": [{"ref": "dt:c-zstd-safe"}]},
        ],
    }  # fmt: skip
    # read-only: the findings, then one analysis per decided finding; never a write
    assert {m for m, _ in fake.calls} == {"GET"}
    assert sum(1 for _, path in fake.calls if path == "api/v1/analysis") == 3
    assert vex.export_file_name(found[0][1]) == "container_app_1.2.vex.cdx.json"


def test_vex_export_command(tmp_path, monkeypatch, capsys):
    from vulnflow.__main__ import main

    _, dt = _vex_portfolio()
    monkeypatch.setattr("vulnflow.__main__._dtrack", lambda required=False: dt)
    env_file = tmp_path / ".env"
    env_file.write_text("")
    args = ["--env-file", str(env_file), "--inventory", str(INV), "--data-dir", str(tmp_path)]
    assert main([*args, "vex", "export", "--project", "container:app"]) == 2  # two versions
    assert "use --out DIR" in capsys.readouterr().err
    assert main([*args, "vex", "export", "--project", "container:app@1.2"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["metadata"]["component"]["version"] == "1.2" and len(doc["vulnerabilities"]) == 3
    assert main([*args, "vex", "export", "--team", "dev", "--out", str(tmp_path / "vex")]) == 0
    assert sorted(p.name for p in (tmp_path / "vex").iterdir()) == [
        "container_app_1.1.vex.cdx.json",
        "container_app_1.2.vex.cdx.json",
    ]


def _openvex(statements):
    return json.dumps(
        {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "govulncheck/vex:x",
            "author": "Unknown Author",
            "timestamp": "2026-12-02T10:59:26Z",
            "version": 1,
            "statements": statements,
        }
    ).encode()


def test_vex_import_applies_only_not_affected_through_the_ledger(inv, tmp_path):
    """#212: govulncheck's OpenVEX (golang.org%2Fx%2Ftext, v1.24.4 for go1.24.4) and a
    vendor's CycloneDX VEX; `affected` is never imported, triaged findings are kept."""
    from datetime import date

    from vulnflow import vex

    fake, dt = _vex_portfolio()
    text = "pkg:golang/golang.org%2Fx%2Ftext@v0.3.0"
    na, absent = "not_affected", "vulnerable_code_not_present"

    def st(name, aliases, purl, status, justification=None, product="Unknown Product"):
        s = {
            "vulnerability": {
                "@id": f"https://pkg.go.dev/vuln/{name}",
                "name": name,
                "aliases": aliases,
            },
            "products": [{"@id": product, "subcomponents": [{"@id": purl}]}],
            "status": status,
        }
        return s | ({"justification": justification} if justification else {})  # fmt: skip

    doc = vex.parse(
        _openvex(
            [
                # matches the GHSA finding by its CVE alias; package linked, not reachable
                st("GO-2022-1059", ["CVE-2022-32149", "GHSA-69ch-w2m2-3vjp"], text, "not_affected",
                   "vulnerable_code_not_in_execute_path"),
                # already decided by govulncheck through go-reach: nothing to do
                st("GO-2020-0015", ["CVE-2020-14040"], text, na, absent),
                # the standard library under govulncheck's version spelling
                st("GO-2025-3956", ["CVE-2025-47906"], "pkg:golang/stdlib@v1.24.4", na, absent),
                st("GO-2021-0113", ["CVE-2021-38561"], text, "affected"),  # never imported
                # another version of the module: not this finding
                st("GO-2022-1059", ["CVE-2022-32149"], "pkg:golang/golang.org/x/text@v0.3.8", na),
            ]
        )
    )  # fmt: skip
    assert doc.kind == "OpenVEX" and doc.statements[0].justification == "CODE_NOT_REACHABLE"
    p1 = vex.find_projects(inv, dt, "container:app@1.2")[0][1]
    ledger = tmp_path / "ignored.jsonl"
    today = date(2026, 12, 2)

    dry = vex.import_vex(dt, "dev", p1, doc, "app.openvex.json", ledger=ledger, today=today)
    where = "dev/container:app@1.2"
    assert dry.written == [  # grouped by state and justification
        f"{where}: stdlib GO-2025-3956 <- NOT_AFFECTED (CODE_NOT_PRESENT)",
        f"{where}: golang.org/x/text GHSA-69ch-w2m2-3vjp <- NOT_AFFECTED (CODE_NOT_REACHABLE)",
    ]
    assert dry.refused == ["CVE-2021-38561: affected (only not_affected is imported)"]
    assert dry.unmatched == 2  # GO-2020-0015 is suppressed (not open), and the v0.3.8 one
    assert not ledger.exists() and {m for m, _ in fake.calls} == {"GET"}

    rep = vex.import_vex(dt, "dev", p1, doc, "app.openvex.json", apply=True, ledger=ledger, today=today)
    assert rep.errors == [] and len(rep.written) == 2
    a = fake.analyses[("p1", "c-golang.org/x/text", "v-GHSA-69ch-w2m2-3vjp")]
    assert (a["analysisState"], a["analysisJustification"], a["isSuppressed"]) == (
        "NOT_AFFECTED",
        "CODE_NOT_REACHABLE",
        True,
    )
    assert a["analysisComments"][0]["comment"] == (
        "OpenVEX VEX app.openvex.json by Unknown Author (2026-12-02): not_affected; imported via "
        "vulnflow; reviewed 2026-12-02"
    )
    assert len(ledger.read_text().splitlines()) == 2  # `unignore` can take them back


def test_vex_import_cyclonedx_whole_project_and_kept_decisions(inv, tmp_path):
    from datetime import date

    from vulnflow import vex

    fake, dt = _vex_portfolio()
    # somebody triaged the stdlib finding by hand: a vendor's VEX doesn't override it
    fake.analyses[("p1", "c-stdlib", "v-GO-2025-3956")] = {
        "analysisState": "IN_TRIAGE", "isSuppressed": False, "analysisComments": []}  # fmt: skip
    cdx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"timestamp": "2026-11-30T00:00:00Z", "authors": [{"name": "Vendor"}],
                     "component": {"bom-ref": "img", "name": "app"}},
        "components": [{"bom-ref": "x", "purl": "pkg:golang/golang.org/x/text@v0.3.0"}],
        "vulnerabilities": [
            {"id": "CVE-2025-47906",
             "analysis": {"state": "not_affected", "justification": "requires_environment",
                          "detail": "the image never runs LookPath"},
             "affects": [{"ref": "img"}]},  # the whole image
            {"id": "CVE-2022-32149", "analysis": {"state": "false_positive"}, "affects": [{"ref": "x"}]},
            {"id": "CVE-2026-1", "analysis": {"state": "exploitable"}, "affects": [{"ref": "img"}]},
            {"id": "CVE-2026-9", "analysis": {"state": "not_affected"}, "affects": [{"ref": "nowhere"}]},
        ],
    }  # fmt: skip
    doc = vex.parse(json.dumps(cdx).encode())
    assert doc.kind == "CycloneDX" and doc.author == "Vendor"
    p1 = vex.find_projects(inv, dt, "container:app@1.2")[0][1]
    rep = vex.import_vex(
        dt,
        "dev",
        p1,
        doc,
        "vendor.cdx.json",
        apply=True,
        ledger=tmp_path / "l.jsonl",
        today=date(2026, 12, 2),
    )
    assert rep.errors == [] and rep.kept == 1  # the stdlib finding somebody triaged
    assert rep.written == [
        "dev/container:app@1.2: golang.org/x/text GHSA-69ch-w2m2-3vjp <- FALSE_POSITIVE"
    ]
    assert rep.refused == ["CVE-2026-1: exploitable (only not_affected is imported)"]
    assert rep.unmatched == 1
    assert fake.analyses[("p1", "c-stdlib", "v-GO-2025-3956")]["analysisState"] == "IN_TRIAGE"

    with pytest.raises(vex.VexError):
        vex.parse(b'{"spdxVersion": "SPDX-2.3"}')
    with pytest.raises(vex.VexError):
        vex.parse(b"not json")


# ---- clients: patch compliance (#213) ------------------------------------------------------


def test_client_flag_defaults_to_macos(tmp_path):
    _, m = load_estate(tmp_path)
    assert m.hosts["mbp"].client and not m.hosts["web1"].client
    _, m = load_estate(tmp_path, MACHINES_TOML + "\n[hosts.mbp]\nclient = false\n")
    assert not m.hosts["mbp"].client
    _, m = load_estate(
        tmp_path, MACHINES_TOML.replace('kind = "linux"', 'kind = "linux"\nclient = true')
    )
    assert m.hosts["lone"].client
    with pytest.raises(SystemExit, match="client"):
        load_estate(tmp_path, MACHINES_TOML + '\n[hosts.mbp]\nclient = "yes"\n')


def test_apple_versions_by_release_line():
    from vulnflow.compliance import AppleReleases, newest_in_line, os_state

    current = ["11.7.11", "15.8.3", "26.7.3", "27.2.1", "10.15.7", "bogus"]
    assert newest_in_line("26.7.1", current) == "26.7.3"
    assert newest_in_line("10.15.6", current) == "10.15.7"
    assert newest_in_line("10.14.6", current) is None  # 10.14 is its own line
    assert newest_in_line("12.7.6", current) is None
    apple = AppleReleases(current, 1.0)
    assert os_state("macos-27.2.1", apple) == ("macOS 27.2.1", "current")
    assert os_state("macos-27.2", apple) == ("macOS 27.2", "behind (27.2.1)")
    assert os_state("macos-12.7.6", apple) == ("macOS 12.7.6", "unsupported line")
    assert os_state("debian-13", apple) == ("debian-13", "unknown")
    assert os_state("macos-27.2.1", AppleReleases([], 0.0)) == ("macOS 27.2.1", "unknown")


def test_apple_list_is_fetched_daily_and_kept_when_apple_is_away(tmp_path):
    from vulnflow.compliance import APPLE_URL, apple_releases
    from vulnflow.report import clients_section

    doc = {"PublicAssetSets": {"macOS": [{"ProductVersion": "27.2.1"}, {"ProductVersion": "26.7.3"}],
                               "iOS": [{"ProductVersion": "27.2"}]}}  # fmt: skip
    asked: list[str] = []

    def fetch(url: str) -> bytes:
        asked.append(url)
        return json.dumps(doc).encode()

    now = 1_800_000_000.0
    r = apple_releases(tmp_path, now, fetch)
    assert (r.macos, r.error, asked) == (["26.7.3", "27.2.1"], "", [APPLE_URL])
    assert apple_releases(tmp_path, now + 3600, fetch).macos == r.macos
    assert len(asked) == 1  # younger than a day: not asked again

    def away(url: str) -> bytes:
        raise OSError("unreachable")

    later = now + 3 * 86400
    old = apple_releases(tmp_path, later, away)
    assert old.macos == r.macos and "unreachable" in old.error
    text = " ".join(b.text for b in clients_section([], old, 0, later).blocks if hasattr(b, "text"))
    assert "3 days old" in text
    # never fetched and Apple away: no list, said so
    none = apple_releases(tmp_path / "empty", later, away)
    assert none.macos == [] and none.fetched_at == 0.0
    text = " ".join(b.text for b in clients_section([], none, 0, later).blocks if hasattr(b, "text"))
    assert "could not be fetched" in text


def test_apple_root_is_checked_before_use(tmp_path):
    from vulnflow.compliance import APPLE_ROOT, apple_context

    assert apple_context().cert_store_stats()["x509_ca"] == 1  # only Apple Root CA
    text = APPLE_ROOT.read_text(encoding="ascii")
    lines = text.splitlines()
    lines[5] = lines[5][:10] + ("A" if lines[5][10] != "A" else "B") + lines[5][11:]
    other = tmp_path / "other.pem"
    other.write_text("\n".join(lines) + "\n", encoding="ascii")
    with pytest.raises(ValueError, match="not Apple Root CA"):
        apple_context(other)


def test_client_status_from_host_project_and_agent_component(tmp_path):
    from vulnflow.compliance import AppleReleases, client_status

    _, machines = load_estate(tmp_path)
    now = 1_800_000_000.0

    def proj(uuid, version, active, days_ago):
        return {"uuid": uuid, "name": "host:mbp", "version": version, "active": active,
                "lastBomImport": int((now - days_ago * 86400) * 1000),
                "tags": [{"name": "kind-laptop"}, {"name": "team-users"}]}  # fmt: skip

    status = [
        {"uuid": "other", "name": "vulnflow-client-status-old"},  # DT matches a substring
        {"uuid": "cs", "name": "vulnflow-client-status"},
    ]
    props = [
        {"groupName": "vulnflow", "propertyName": "client:brew-outdated", "propertyValue": "2"},
        {"groupName": "vulnflow", "propertyName": "client:brew-outdated-list",
         "propertyValue": "curl 8.1 -> 8.2, git 2.50 -> 2.51"},
    ]  # fmt: skip
    t = FakeTransport(
        {
            "GET /api/v1/project/tag/kind-laptop": [
                proj("old", "macos-27.1", True, 9),
                proj("new", "macos-27.2", True, 1.5),
                proj("gone", "macos-27.3", False, 0),
            ],
            "GET /api/v1/component/identity": status,
            "GET /api/v1/component/cs/property": props,
        }
    )
    errors: list[str] = []
    rows = client_status(
        DependencyTrack("http://dt", "k", transport=t),
        machines,
        AppleReleases(["27.2.1"], now),
        errors,
        now,
    )
    assert not errors
    assert [(r.host, r.team, r.os, r.os_state, r.outdated) for r in rows] == [
        ("mbp", "users", "macOS 27.2", "behind (27.2.1)", 2)
    ]
    assert rows[0].outdated_list == "curl 8.1 -> 8.2, git 2.50 -> 2.51"
    assert rows[0].last_push_days == pytest.approx(1.5)
    assert not rows[0].compliant
    urls = [u for _, u, _, _ in t.calls]
    assert any(
        "/api/v1/component/identity?name=vulnflow-client-status&project=new&pageSize=" in u for u in urls
    )
    assert not any("/api/v1/project/tag/kind-host" in u for u in urls)  # no linux client


def test_client_findings_hidden_unless_kev_or_p1():
    from vulnflow.compliance import is_hidden

    clients = frozenset({"host:mbp"})
    assert is_hidden("host:mbp", 2, False, clients)
    assert not is_hidden("host:mbp", 1, False, clients)
    assert not is_hidden("host:mbp", 4, True, clients)
    assert not is_hidden("host:web", 4, False, clients)


def test_report_leaves_out_hidden_client_findings():
    from vulnflow.report import OpenFinding, findings_section

    def f(project, vuln, tier):
        return OpenFinding("users", project, "1", "curl", "8.1", vuln, "HIGH", tier)

    shown, hidden, old = f("host:web", "CVE-1", 2), f("host:mbp", "CVE-2", 2), f("host:web", "CVE-0", 2)
    current = {x.key: x for x in (shown, hidden)}
    s = findings_section({old.key: {}}, current, set(), weekly=False, hidden={hidden.key})
    text = " ".join(b.text for b in s.blocks if hasattr(b, "text"))
    assert "**1** new, **1** resolved" in text and "1 open findings on clients" in text
    from vulnflow.report import Table

    rows = next(b for b in s.blocks if isinstance(b, Table)).rows
    assert [r[2] for r in rows] == ["`CVE-1`"]


def test_dt_to_dojo_sends_only_kev_and_p1_of_clients(tmp_path):
    from vulnflow.clients import DefectDojo
    from vulnflow.ranking import Ranker

    inv, machines = load_estate(tmp_path)

    def finding(vid, matrix):
        v = {"vulnId": vid, "severity": "HIGH", "cvssV3BaseScore": 8.0}
        return {"component": {"name": "curl"}, "matrix": matrix, "vulnerability": v}

    fpf = {"version": "1.2", "findings": [finding("CVE-1", "m:c:1"), finding("CVE-K", "m:c:k")]}

    def by_tag(m, url, h, b):
        if "/tag/team-users" not in url:
            return Response(200, b"[]", {"X-Total-Count": "0"})
        row = {"uuid": "m", "name": "host:mbp", "version": "macos-27.2.1", "active": True,
               "tags": [{"name": "team-users"}]}  # fmt: skip
        return Response(200, json.dumps([row]).encode(), {"X-Total-Count": "1"})

    sent: list[bytes] = []

    def reimport(m, url, h, b):
        sent.append(b)
        return Response(200, json.dumps({"test_id": 7, "statistics": {}}).encode(), {})

    t = FakeTransport(
        {
            "GET /api/v1/project/tag/": by_tag,
            "GET /export": fpf,
            "POST /reimport-scan/": reimport,
            "GET /api/v2/findings/": {"results": [], "next": None},
        }
    )
    ranker = Ranker(inv.rules, kev={"CVE-K": {"cveID": "CVE-K"}}, machines=machines, record=[])
    rep = dt_to_dojo(
        inv,
        DependencyTrack("http://dt", "k", transport=t),
        DefectDojo("http://dd", "k", transport=t),
        machines=machines,
        ranker=ranker,
    )
    assert not rep.errors, rep.errors
    assert rep.done[0].endswith(", 1 held back (client, neither KEV nor P1: 1))")
    assert b"CVE-K" in sent[0] and b"CVE-1" not in sent[0]
    # both still reach finding-watch, once each
    assert ranker.record is not None
    assert sorted(r.vuln_id for r in ranker.record) == ["CVE-1", "CVE-K"]


def test_priorities_and_tui_hide_client_findings(tmp_path, monkeypatch, capsys):
    from vulnflow import tui
    from vulnflow.__main__ import main
    from vulnflow.findrows import FindingRow

    inv_file = tmp_path / "inv.toml"
    inv_file.write_text(TEAMS_TOML, encoding="utf-8")
    (tmp_path / "machines.toml").write_text(MACHINES_TOML, encoding="utf-8")
    rows = [
        _ranked(project="host:mbp", vuln_id="CVE-2", tier=2, kev=False),
        _ranked(project="host:mbp", vuln_id="CVE-K", tier=2, kev=True),
        _ranked(project="host:web1", vuln_id="CVE-3", tier=2, kev=False),
    ]
    monkeypatch.setattr("vulnflow.ranking.rank_findings", lambda *a, **k: list(rows))
    monkeypatch.setattr(
        "vulnflow.__main__._dtrack",
        lambda required=False: DependencyTrack("http://dt", "k", transport=FakeTransport({})),
    )
    env_file = tmp_path / ".env"
    env_file.write_text("")
    args = ["--env-file", str(env_file), "--inventory", str(inv_file), "--data-dir", str(tmp_path),
            "--machines", str(tmp_path / "machines.toml")]  # fmt: skip
    assert main([*args, "priorities", "--json"]) == 0
    assert [r["vuln_id"] for r in json.loads(capsys.readouterr().out)] == ["CVE-K", "CVE-3"]
    assert main([*args, "priorities"]) == 0
    assert "1 on clients (neither KEV nor P1) not shown" in capsys.readouterr().err
    assert main([*args, "priorities", "--all", "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 3

    def row(project, vuln, tier, kev=False):
        return FindingRow("users", project, "1", f"p-{project}", "curl", "8.1", f"c-{vuln}", vuln,
                          f"v-{vuln}", "HIGH", tier=tier, kev=kev)  # fmt: skip

    finding_rows = [
        row("host:mbp", "CVE-2", 2),
        row("host:mbp", "CVE-K", 2, True),
        row("host:web1", "CVE-3", 2),
    ]
    app = tui.App(
        tui.Sources(
            findings=lambda: (finding_rows, []),
            alerts=lambda: [],
            hosts=lambda w: [],
            updates=lambda: [],
            details=lambda r: [],
            write=None,
            clients=frozenset({"host:mbp"}),
        )
    )
    app.reload()
    assert sorted(r.vuln_id for r in app.visible()) == ["CVE-3", "CVE-K"]
    scr = FakeScreen([])
    app.draw(scr)
    assert "hidden=1 (clients, held back; c: show)" in scr.lines[1]
    app.handle(scr, ord("c"))
    assert sorted(r.vuln_id for r in app.visible()) == ["CVE-2", "CVE-3", "CVE-K"]
    scr = FakeScreen([])
    app.draw(scr)
    assert "hidden=shown (c: hide)" in scr.lines[1]


# ---- the fixes file for the start page (#216) ----------------------------------------------


def _fix_portfolio() -> tuple[Any, list[str]]:
    """FakePortfolio plus DT's vulnerability records; the reads are counted."""

    def f(proj, comp, version, vuln, severity="HIGH"):
        return {
            "component": {"uuid": f"{proj}-{comp}", "name": comp, "version": version,
                          "purl": f"pkg:npm/{comp}@{version}"},
            "vulnerability": {"uuid": f"V-{vuln}", "vulnId": vuln, "source": "GITHUB",
                              "severity": severity, "cvssV3BaseScore": 9.8},
            "analysis": {},
        }  # fmt: skip

    def proj(uuid, name, team):
        return {
            "uuid": uuid,
            "name": name,
            "version": "1",
            "active": True,
            "tags": [{"name": f"team-{team}"}],
        }

    portfolio = FakePortfolio(
        [
            proj("a", "container:web", "dev"),
            proj("b", "container:api", "dev"),
            proj("c", "container:db", "sysadm"),
        ],
        {
            "a": [f("a", "undici", "6.0.0", "GHSA-fix"), f("a", "lodash", "4.0.0", "GHSA-kev")],
            "b": [f("b", "undici", "6.0.0", "GHSA-fix")],
            "c": [f("c", "undici", "6.0.0", "GHSA-fix")],
        },
    )
    records = {
        "GHSA-fix": {"affectedComponents": [
            {"identityType": "PURL", "identity": "pkg:npm/undici", "versionEndExcluding": "6.21.2"}]},
        "GHSA-kev": {"affectedComponents": [], "patchedVersions": ""},
    }  # fmt: skip
    reads: list[str] = []
    # the agent's vulnflow-image component of container:web; the url label isn't http(s)
    portfolio.named[("a", "vulnflow-image")] = [{"uuid": "img-a", "name": "vulnflow-image"}]
    portfolio.properties["img-a"] = [
        {
            "groupName": "vulnflow",
            "propertyName": "image:source",
            "propertyValue": "https://github.com/acme/web",
        },
        {"groupName": "vulnflow", "propertyName": "image:url", "propertyValue": "javascript:alert(1)"},
    ]

    def transport(method, url, headers, body, timeout):
        if "/api/v1/vulnerability/source/" in url:
            vid = url.rsplit("/", 1)[1]
            reads.append(vid)
            return Response(200, json.dumps(records[vid]).encode(), {})
        return portfolio(method, url, headers, body, timeout)

    return transport, reads


def test_fixes_file_is_written_per_team_and_reads_records_from_the_cache(inv, tmp_path):
    from datetime import UTC, datetime

    from vulnflow import fixfile
    from vulnflow.ranking import Ranker, VectorCache

    transport, reads = _fix_portfolio()
    dt = DependencyTrack("http://dt", "k", transport=transport)
    path = tmp_path / fixfile.FILE
    path.write_text("")  # vulnflow.sh creates it empty
    inode = path.stat().st_ino

    def ranker():
        return Ranker(inv.rules, {"GHSA-KEV": {}}, VectorCache(dt, tmp_path / "cvss-vectors.json"))

    at = datetime(2026, 12, 2, 10, 30, tzinfo=UTC)
    written, errors = fixfile.update(inv, dt, tmp_path, None, ranker(), None, at)
    assert (written, errors) == (True, [])
    assert path.stat().st_ino == inode  # in place: the bind mounts pin the inode
    doc = json.loads(path.read_text())
    assert doc["at"] == "2026-12-02T10:30:00+00:00" and doc["format"] == 1
    assert doc["tracker_age_days"] is None and doc["errors"] == []
    images = {f["fix"]: f for f in doc["fixes"]}
    assert set(images) == {
        "container:web@1: update or rebuild the image",
        "container:api@1: update or rebuild the image",
        "container:db@1: update or rebuild the image",
    }
    assert images["container:db@1: update or rebuild the image"] == {
        "kind": "image",
        "fix": "container:db@1: update or rebuild the image",
        "changes": ["undici 6.0.0 -> 6.21.2"],
        "tier": 3,  # an image without asset context: P3, the long tail
        "kev": False,
        "needs_action": False,
        "vulnerabilities": ["GHSA-fix"],
        "sources": {"GHSA-fix": "GITHUB"},
        "links": [["Docker Hub", "https://hub.docker.com/_/db"]],
        "carrier": "",
        "teams": {
            "sysadm": {
                "findings": 1,
                "projects": ["container:db@1"],
                "components": {"container:db@1": "c-undici"},
            }
        },
    }
    # the image's own source label first, then its registry page; never the bad url label
    assert images["container:web@1: update or rebuild the image"]["links"] == [
        ["source", "https://github.com/acme/web"],
        ["Docker Hub", "https://hub.docker.com/_/web"],
    ]
    assert doc["without_fix"] == [
        {
            "vuln_id": "GHSA-kev",
            "component": "lodash",
            "version": "4.0.0",
            "tier": 1,
            "kev": True,
            "why": "no fixed version recorded",
            "source": "GITHUB",
            "links": [["npm", "https://www.npmjs.com/package/lodash"]],
            "teams": {"dev": ["container:web@1"]},
        }
    ]
    assert doc["waiting"] == {"no fixed version recorded": {"dev": 1}}
    assert sorted(reads) == ["GHSA-fix", "GHSA-kev"]
    # the next round: records from the cache on disk, the one without a fix only after a day
    fixfile.update(inv, dt, tmp_path, None, ranker(), None, at)
    assert sorted(reads) == ["GHSA-fix", "GHSA-kev"]


def test_fixes_file_not_touched_when_findings_are_incomplete(inv, tmp_path):
    from vulnflow import fixfile
    from vulnflow.ranking import Ranker

    path = tmp_path / fixfile.FILE
    path.write_text('{"format": 1}\n')
    dt = DependencyTrack("http://dt", "k", transport=FakeTransport({}))  # every request 404
    written, errors = fixfile.update(inv, dt, tmp_path, None, Ranker(inv.rules, {}), None)
    assert not written and errors[0].startswith("findings incomplete, not updated")
    assert path.read_text() == '{"format": 1}\n'


def test_fixes_file_write_in_place_and_read(tmp_path):
    from vulnflow import fixfile

    path = tmp_path / "fixes.json"
    assert fixfile.read(path)[1].startswith("cannot read")
    path.write_text("")
    assert fixfile.read(path) == (None, "no dt2dojo round has written the fixes yet")
    fixfile.write(path, {"format": 1, "fixes": ["x" * 100]})
    inode = path.stat().st_ino
    fixfile.write(path, {"format": 1, "fixes": []})  # shorter: the rest is cut off
    assert path.stat().st_ino == inode
    assert fixfile.read(path) == ({"format": 1, "fixes": []}, "")
    path.write_text('{"format": 1, "fix')  # caught mid-write
    slept: list[float] = []
    assert fixfile.read(path, slept.append) == (
        None,
        "the fixes file is being written; reload in a moment",
    )
    assert len(slept) == fixfile.READ_TRIES - 1
    path.write_text('{"format": 2}')
    assert "unknown format" in fixfile.read(path)[1]


def test_record_cache_rechecks_a_missing_fix_after_a_day(tmp_path):
    from vulnflow.ranking import NO_FIX_TTL, VECTOR_TTL, VectorCache

    rec = {"affectedComponents": [
        {"identityType": "PURL", "identity": "pkg:npm/undici", "versionEndExcluding": "6.21.2"},
        {"identityType": "PURL", "identity": "pkg:npm/other", "versionEndExcluding": "9"}],
        "patchedVersions": "7.0.1"}  # fmt: skip
    served = [{"affectedComponents": []}, rec]
    t = FakeTransport({"GET /api/v1/vulnerability/source/GITHUB/vuln/GHSA-1": lambda *a: Response(
        200, json.dumps(served.pop(0) if len(served) > 1 else served[0]).encode(), {})})  # fmt: skip
    clock = [1_800_000_000.0]
    cache = VectorCache(
        DependencyTrack("http://dt", "k", transport=t), tmp_path / "v.json", lambda: clock[0]
    )
    purl = "pkg:npm/undici@6.0.0"
    assert cache.fixed_versions("GITHUB", "GHSA-1", purl) == []
    clock[0] += NO_FIX_TTL / 2
    assert cache.fixed_versions("GITHUB", "GHSA-1", purl) == []
    assert len(t.calls) == 1  # no fix, but younger than a day
    clock[0] += NO_FIX_TTL
    assert cache.fixed_versions("GITHUB", "GHSA-1", purl) == ["6.21.2", "7.0.1"]
    clock[0] += VECTOR_TTL / 2
    assert cache.fixed_versions("GITHUB", "GHSA-1", purl) == ["6.21.2", "7.0.1"]
    assert len(t.calls) == 2
    # an entry from before #216 has no patchedVersions: read once more
    cache.data["GITHUB/GHSA-1"].pop("p")
    cache.fixed_versions("GITHUB", "GHSA-1", purl)
    assert len(t.calls) == 3


def test_fixed_from_ranges_agrees_with_the_record():
    from vulnflow.gomap import compact_ranges
    from vulnflow.patches import dt_fixed_versions, fixed_from_ranges

    rec = {"affectedComponents": [
        {"identityType": "PURL", "identity": "pkg:golang/x/net", "versionEndExcluding": "0.36.0"},
        {"identityType": "PURL", "identity": "pkg:golang/x/net", "versionEndIncluding": "0.1.0"},
        {"identityType": "CPE", "identity": "cpe:2.3:a:x:net", "versionEndExcluding": "9"},
        {"identityType": "PURL", "identity": "pkg:golang/x/net", "versionEndExcluding": "0.38.0"}],
        "patchedVersions": "0.40.0, 0.36.0"}  # fmt: skip
    patched = "0.40.0, 0.36.0"
    for purl in ("pkg:golang/x/net@v0.30.0", "pkg:golang/other@1", ""):
        want = dt_fixed_versions(rec, purl)
        assert fixed_from_ranges(compact_ranges(rec), patched, purl) == want


# ---- carriers: update available or waiting on upstream (#217) ------------------------------

APT_POLICY = """containerd.io:
  Installed: 2.4.2-4~debian.13~trixie
  Candidate: 2.4.2-4~debian.13~trixie
  Version table:
 *** 2.4.2-4~debian.13~trixie 500
        500 https://download.docker.com/linux/debian trixie/stable amd64 Packages
        100 /var/lib/dpkg/status
docker-ce:
  Installed: 5:29.10.1-1~debian.13~trixie
  Candidate: 5:29.10.2-1~debian.13~trixie
  Version table:
libc6:
  Installed: 2.41-12+deb13u5
  Candidate: 2.41-12+deb13u5
gone:
  Installed: (none)
  Candidate: (none)
"""


def test_agent_parses_apt_policy_and_dpkg_owners(tmp_path):
    agent = load_agent()
    assert agent.parse_apt_policy(APT_POLICY) == {
        "containerd.io": ("2.4.2-4~debian.13~trixie", "2.4.2-4~debian.13~trixie"),
        "docker-ce": ("5:29.10.1-1~debian.13~trixie", "5:29.10.2-1~debian.13~trixie"),
        "libc6": ("2.41-12+deb13u5", "2.41-12+deb13u5"),
        "gone": ("(none)", "(none)"),
    }
    (tmp_path / "containerd.io.list").write_text("/.\n/usr\n/usr/bin\n/usr/bin/containerd\n")
    (tmp_path / "libc6:amd64.list").write_text("/lib/x86_64-linux-gnu/libc.so.6\n")  # usrmerge
    owners = agent.dpkg_owners(
        {"/usr/bin/containerd", "/usr/lib/x86_64-linux-gnu/libc.so.6", "/opt/x"}, tmp_path
    )
    assert owners == {
        "/usr/bin/containerd": "containerd.io",
        "/usr/lib/x86_64-linux-gnu/libc.so.6": "libc6:amd64",
    }


def test_agent_carriers_from_apt_and_homebrew():
    agent = load_agent()

    def mod(name, *paths, purl=None):
        props = [{"name": f"syft:location:{i}:path", "value": p} for i, p in enumerate(paths)]
        return {
            "name": name,
            "version": "v1",
            "purl": purl or f"pkg:golang/{name}@v1",
            "properties": props,
        }

    cellar = "/home/linuxbrew/.linuxbrew/Cellar"
    sbom = {
        "components": [
            mod("jose", "/usr/bin/containerd"),
            mod("archive", "/usr/bin/dockerd", "/usr/bin/containerd"),
            mod("cobra", f"{cellar}/gh/2.60.0/bin/gh"),
            mod("stdlib", "/usr/bin/containerd", "/home/me/bin/tool"),  # one file unowned
            mod("libc6", "/usr/lib/libc.so.6", purl="pkg:deb/debian/libc6@2.41"),  # itself a package
            {"name": "gh", "version": "2.60.0", "purl": "pkg:generic/gh@2.60.0",
             "properties": [{"name": "vulnflow:source", "value": "homebrew"},
                            {"name": agent.BREW_LATEST, "value": "2.61.0"}]},
            {"type": "data", "name": agent.CLIENT_STATUS,
             "properties": [{"name": agent.BREW_INDEX, "value": "2026-12-01"}]},
        ]
    }  # fmt: skip
    asked: list[set[str]] = []

    def owners(paths):
        asked.append(set(paths))
        return {"/usr/bin/containerd": "containerd.io", "/usr/bin/dockerd": "docker-ce"}

    def policy(pkgs):
        asked.append(set(pkgs))
        return {k: v for k, v in agent.parse_apt_policy(APT_POLICY).items() if k in pkgs}

    assert agent.add_carriers(sbom, owners, policy, "2026-12-02") == 3
    got = {c["name"]: agent._prop(c, agent.CARRIER) for c in sbom["components"]}
    assert got == {
        "jose": "apt containerd.io 2.4.2-4~debian.13~trixie current 2026-12-02",
        "archive": "apt containerd.io 2.4.2-4~debian.13~trixie current 2026-12-02; "
        "apt docker-ce 5:29.10.1-1~debian.13~trixie -> 5:29.10.2-1~debian.13~trixie 2026-12-02",
        "cobra": "brew gh 2.60.0 -> 2.61.0 2026-12-01",
        "stdlib": "",
        "libc6": "",
        "gh": "",
        agent.CLIENT_STATUS: "",
    }
    # dpkg is asked only about binaries outside the Cellar; apt only about their owners
    assert asked == [
        {"/usr/bin/containerd", "/usr/bin/dockerd", "/home/me/bin/tool"},
        {"containerd.io", "docker-ce"},
    ]


def test_agent_brew_marks_outdated_formulae_and_index_day():
    agent = load_agent()

    def formula(name, outdated, installed, stable):
        return {"name": name, "outdated": outdated, "versions": {"stable": stable},
                "installed": [{"version": installed}]}  # fmt: skip

    info = {
        "formulae": [formula("gh", True, "2.60.0", "2.61.0"), formula("jq", False, "1.8", "1.8")],
        "casks": [],
    }
    comps = agent.brew_bom(info, {}, None, "2026-12-01")["components"]
    by = {c["name"]: c for c in comps}
    assert agent._prop(by["gh"], agent.BREW_LATEST) == "2.61.0"
    assert agent._prop(by["jq"], agent.BREW_LATEST) == ""
    assert agent._prop(by[agent.CLIENT_STATUS], agent.BREW_INDEX) == "2026-12-01"


def test_parse_carrier_needs_a_fresh_complete_answer():
    import datetime as dt_

    from vulnflow.fixes import CARRIER_MAX_AGE, parse_carrier

    today = dt_.date(2026, 12, 2)
    assert parse_carrier("apt containerd.io 2.4.2-4 current 2026-12-02", today) == ("current", [])
    up = "apt containerd.io 2.4.2-4 current 2026-12-02; apt docker-ce 5:29.1 -> 5:29.2 2026-12-01"
    assert parse_carrier(up, today) == ("upgrade", ["docker-ce 5:29.1 -> 5:29.2"])
    old = (today - dt_.timedelta(days=CARRIER_MAX_AGE + 1)).isoformat()
    assert parse_carrier(f"apt containerd.io 2.4.2-4 current {old}", today) == ("unknown", [])
    assert parse_carrier("brew gh 2.60.0 current ?", today) == ("unknown", [])
    assert parse_carrier("", today) == ("unknown", [])
    assert parse_carrier("apt containerd.io weird", today) == ("unknown", [])


def test_fixes_wait_for_upstream_when_every_carrier_is_current():
    import datetime as dt_

    from vulnflow.fixes import WAITING_RELEASE, FixLookup, group_fixes

    today = dt_.date.today().isoformat()
    rows = [r for r in _fix_rows() if "go-jose" in r.component]  # web1 (KEV) and web2

    def lookup_with(carriers):
        def props(m, url, h, b):
            host = next((k for k in carriers if f"host:{k}-" in url), "")
            value = carriers.get(host, "")
            body = (
                [{"groupName": "vulnflow", "propertyName": "carrier", "propertyValue": value}]
                if value
                else []
            )
            return Response(200, json.dumps(body).encode(), {})

        t = FakeTransport(
            {"GET /api/v1/vulnerability/source/": _patched_versions, "GET /property": props}
        )
        return FixLookup(DependencyTrack("http://dt", "k", transport=t))

    current = f"apt containerd.io 2.4.2-4 current {today}"
    fx = group_fixes(rows, lookup_with({"web1": current, "web2": current}), lambda r: r.kev)
    assert fx.groups == [] and fx.buckets == {WAITING_RELEASE: 2}
    # the KEV one is still listed as needing a mitigation (no fix to apply)
    assert [r.project for r in fx.urgent_without_fix(lambda r: r.kev)] == ["host:web1"]
    # one host without the property (an older agent): not known, the fix stays
    fx = group_fixes(rows, lookup_with({"web1": current}), lambda r: r.kev)
    assert [g.title for g in fx.groups] == ["github.com/go-jose/go-jose/v4 v4.1.5 -> 4.1.6"]
    assert fx.groups[0].carrier == ""


def test_purl_links_map_package_urls_offline():
    from vulnflow.purllinks import purl_links

    assert purl_links(
        "pkg:deb/debian/libssl3t64@3.5.1-1?arch=amd64&upstream=openssl&distro=debian-13"
    ) == [("Debian tracker", "https://tracker.debian.org/pkg/openssl")]
    assert purl_links("pkg:deb/ubuntu/curl@8.5.0") == [
        ("Launchpad", "https://launchpad.net/ubuntu/+source/curl")
    ]
    assert purl_links("pkg:golang/github.com/containerd/containerd/v2@v2.1.0#api") == [
        ("repository", "https://github.com/containerd/containerd"),
        ("pkg.go.dev", "https://pkg.go.dev/github.com/containerd/containerd/v2"),
    ]
    assert purl_links("pkg:golang/golang.org/x/net@v0.30.0")[0] == (
        "repository",
        "https://github.com/golang/net",
    )
    assert purl_links("pkg:golang/stdlib@go1.24.4") == [
        ("Go releases", "https://go.dev/doc/devel/release")
    ]
    assert purl_links("pkg:pypi/Jinja2@3.1.4") == [("PyPI", "https://pypi.org/project/Jinja2/")]
    assert purl_links("pkg:npm/%40babel/core@7.0.0") == [
        ("npm", "https://www.npmjs.com/package/@babel/core")
    ]
    assert purl_links("pkg:cargo/rustls@0.23.0") == [("crates.io", "https://crates.io/crates/rustls")]
    assert purl_links("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0") == [
        ("Maven Central", "https://central.sonatype.com/artifact/org.apache.logging.log4j/log4j-core")
    ]
    assert purl_links("pkg:brew/jq@1.7.1") == [("Homebrew", "https://formulae.brew.sh/formula/jq")]
    # nothing to say: no guessing
    assert purl_links("pkg:generic/busybox@1.37.0") == [] and purl_links("") == []
    assert purl_links("pkg:rpm/redhat/bash@5.1-1.el9") == []


def test_image_label_and_advisory_links():
    from vulnflow.purllinks import advisory_link, image_links, label_links

    assert image_links("nginx") == [("Docker Hub", "https://hub.docker.com/_/nginx")]
    assert image_links("docker.io/library/postgres") == [
        ("Docker Hub", "https://hub.docker.com/_/postgres")
    ]
    assert image_links("grafana/grafana") == [("Docker Hub", "https://hub.docker.com/r/grafana/grafana")]
    assert image_links("quay.io/keycloak/keycloak") == [
        ("Quay", "https://quay.io/repository/keycloak/keycloak")
    ]
    assert image_links("ghcr.io/acme/app") == [("GitHub", "https://github.com/acme")]
    assert image_links("registry.example.net:5000/app") == []
    # labels are the image author's: only absolute http(s) URLs, no credentials or spaces
    assert label_links("https://github.com/acme/app", "https://github.com/acme/app") == [
        ("source", "https://github.com/acme/app")
    ]
    for bad in (
        "javascript:alert(1)",
        "git@github.com:a/b.git",
        "https://u:p@x.org/",
        "https://x.org/a b",
        "/rel",
    ):
        assert label_links(bad, "") == []
    assert advisory_link("DEBIAN-CVE-2026-1") == (
        "Debian security tracker",
        "https://security-tracker.debian.org/tracker/CVE-2026-1",
    )
    assert advisory_link("GHSA-abcd-efgh-ijkl") == (
        "osv.dev",
        "https://osv.dev/vulnerability/GHSA-abcd-efgh-ijkl",
    )
    assert advisory_link("INTERNAL-1") is None


def test_agent_keeps_the_image_labels_in_a_data_component():
    agent = load_agent()
    doc = {
        "metadata": {
            "properties": [
                {"name": "syft:image:labels:maintainer", "value": "someone"},
                {
                    "name": "syft:image:labels:org.opencontainers.image.source",
                    "value": "https://github.com/acme/app",
                },
                {"name": "syft:image:labels:org.opencontainers.image.version", "value": "1.2.3"},
                {"name": "syft:image:labels:org.opencontainers.image.url", "value": "x" * 501},
            ]
        },
        "components": [],
    }
    assert agent.image_status([doc]) == {
        "type": "data",
        "bom-ref": "vulnflow-image",
        "name": "vulnflow-image",
        "properties": [
            {"name": "vulnflow:image:source", "value": "https://github.com/acme/app"},
            {"name": "vulnflow:image:version", "value": "1.2.3"},
        ],
    }
    assert agent.image_status([{"components": []}]) is None
    # same name as the server reads
    from vulnflow import purllinks

    assert agent.IMAGE_COMPONENT == purllinks.IMAGE_COMPONENT
    assert purllinks.IMAGE_SOURCE in agent.IMAGE_LABELS.values()
    assert purllinks.IMAGE_URL in agent.IMAGE_LABELS.values()


def test_fixes_file_image_label_failure_is_counted_not_fatal(inv, tmp_path):
    from vulnflow import fixfile
    from vulnflow.ranking import Ranker, VectorCache

    transport, _ = _fix_portfolio()

    def failing(method, url, headers, body, timeout):
        if "/api/v1/component/identity" in url:
            return Response(500, b"boom", {})
        return transport(method, url, headers, body, timeout)

    dt = DependencyTrack("http://dt", "k", transport=failing)
    ranker = Ranker(inv.rules, {"GHSA-KEV": {}}, VectorCache(dt, tmp_path / "cvss-vectors.json"))
    written, errors = fixfile.update(inv, dt, tmp_path, None, ranker, None)
    assert written and len(errors) == 1 and errors[0].startswith("image labels:")
    doc = json.loads((tmp_path / fixfile.FILE).read_text())
    assert doc["errors"][0].startswith("3 image label lookup(s) failed")
    web = next(f for f in doc["fixes"] if f["fix"].startswith("container:web@1"))
    assert web["links"] == [["Docker Hub", "https://hub.docker.com/_/web"]]


# ---- findings held back from DefectDojo and the views (#225) -------------------------------


class _FakeDebTracker:
    """debian.DebianTracker's index/lookup: {CVE: urgency} for package libxml2 on trixie."""

    def __init__(self, urgency: dict[str, str], fail: bool = False):
        self.urgency, self.fail, self.lookups = urgency, fail, 0

    def index(self) -> dict[str, Any]:
        if self.fail:
            raise OSError("no tracker file")
        return {}

    def lookup(self, cve: str, packages: set[str], release: str) -> Any:
        from vulnflow.debian import DebianInfo

        self.lookups += 1
        if cve not in self.urgency or "libxml2" not in packages or release != "trixie":
            return None
        return DebianInfo("libxml2", release, "open", self.urgency[cve], "")


def _held_finding(vid: str, comp: str = "c1", purl: str = "") -> dict[str, Any]:
    purl = purl or "pkg:deb/debian/libxml2@2.9.14%2Bdfsg-1.3?arch=amd64&distro=debian-13"
    return {
        "component": {"uuid": comp, "name": "libxml2", "version": "2.9.14", "purl": purl},
        "vulnerability": {"vulnId": vid, "severity": "MEDIUM", "cvssV3BaseScore": 5.0},
        "matrix": f"p1:{comp}:{vid}",
    }


def _held_project() -> Any:
    from vulnflow.clients import DTProject

    return DTProject(uuid="p1", name="container:app", version="1+h1", active=True, tags=["team-sysadm"])


def test_holdback_split_keeps_kev_and_holds_debian_unimportant(inv):
    from vulnflow.holdback import HoldBack
    from vulnflow.ranking import Ranker

    ranker = Ranker(inv.rules, kev={"CVE-2026-9": {"cveID": "CVE-2026-9"}}, record=[])
    tracker = _FakeDebTracker(
        {
            "CVE-2026-1": "unimportant",
            "CVE-2026-2": "end-of-life",
            "CVE-2026-9": "unimportant",
            "CVE-2026-3": "low",
        }
    )
    hb = HoldBack(ranker, tracker=tracker)
    findings = [
        _held_finding("DEBIAN-CVE-2026-1", "c1"),  # DT's OSV id for a Debian record
        _held_finding("CVE-2026-2", "c2"),  # end-of-life: forwarded, to handle or accept
        _held_finding("CVE-2026-9", "c3"),  # KEV: always forwarded
        _held_finding("CVE-2026-3", "c4"),  # low: forwarded
        _held_finding("CVE-2026-1", "c5", purl="pkg:npm/x@1"),  # not Debian
    ]
    fpf = json.dumps({"version": "1.2", "findings": findings}).encode()
    kept, held = hb.split(fpf, _held_project(), "sysadm")
    assert [f["vulnerability"]["vulnId"] for f in json.loads(kept)["findings"]] == [
        "CVE-2026-2",
        "CVE-2026-9",
        "CVE-2026-3",
        "CVE-2026-1",
    ]
    assert held == {"p1:c1:DEBIAN-CVE-2026-1": "debian-unimportant"}
    assert sorted(hb.held) == ["c1|DEBIAN-CVE-2026-1"]
    assert not hb.errors
    # every finding ranked once for the team, held back or not (finding-watch's record)
    assert ranker.record is not None and len(ranker.record) == 5


def test_holdback_forwards_everything_when_the_tracker_fails(inv):
    from vulnflow.holdback import HoldBack
    from vulnflow.ranking import Ranker

    tracker = _FakeDebTracker({"CVE-2026-1": "unimportant"}, fail=True)
    hb = HoldBack(Ranker(inv.rules, record=[]), tracker=tracker)
    fpf = json.dumps({"findings": [_held_finding("CVE-2026-1"), _held_finding("CVE-2026-1", "c2")]})
    kept, held = hb.split(fpf.encode(), _held_project(), "sysadm")
    assert len(json.loads(kept)["findings"]) == 2 and held == {}
    assert hb.errors == ["Debian tracker: no tracker file; Debian findings all forwarded"]
    assert tracker.lookups == 0


def test_held_record_carries_since_and_keeps_failed_projects(tmp_path):
    from datetime import date

    from vulnflow.holdback import Held, HeldRecord, write

    path = tmp_path / "held-back.json"
    path.write_text("")  # vulnflow.sh creates it empty before the bind mount
    assert HeldRecord.load(path).entries == {} and not HeldRecord.load(path).problem
    write(
        path,
        {
            "c1|CVE-1": Held("p1", "container:a", "sysadm", "debian-unimportant", "p1:c1:v1"),
            "c2|CVE-2": Held("p2", "container:b", "sysadm", "debian-unimportant", "p2:c2:v2"),
            "c3|CVE-3": Held("p3", "host:c", "users", "client", "p3:c3:v3"),
        },
        set(),
        today=date(2026, 12, 1),
    )
    inode = path.stat().st_ino
    write(
        path,
        {  # c1 again with the same reason, c2 now for another reason; p3 failed this round
            "c1|CVE-1": Held("p1", "container:a", "sysadm", "debian-unimportant", "p1:c1:v1"),
            "c2|CVE-2": Held("p2", "container:b", "sysadm", "client", "p2:c2:v2"),
        },
        {"p3"},
        today=date(2026, 12, 8),
    )
    assert path.stat().st_ino == inode  # in place: the bind mount pins the inode
    rec = HeldRecord.load(path)
    assert {k: (e["reason"], e["since"]) for k, e in rec.entries.items()} == {
        "c1|CVE-1": ("debian-unimportant", "2026-12-01"),
        "c2|CVE-2": ("client", "2026-12-08"),
        "c3|CVE-3": ("client", "2026-12-01"),
    }
    assert rec.reason("c1", "cve-1") == "debian-unimportant"
    assert rec.reason("c1", "CVE-1", kev=True) == ""  # KEV is always shown
    assert rec.reason("c9", "CVE-1") == ""
    # a team whose projects couldn't be listed keeps its entries too
    write(path, {}, {"team:users"}, today=date(2026, 12, 9))
    assert sorted(HeldRecord.load(path).entries) == ["c3|CVE-3"]
    path.write_text('{"format": 1, "findi')  # caught mid-write
    assert HeldRecord.load(path).problem.endswith("nothing held back this time")


def test_apply_tiers_tags_held_back_findings_and_untags_forwarded(inv):
    from vulnflow.dojo_tiers import apply_tiers
    from vulnflow.ranking import Ranker

    forwarded = _held_finding("CVE-2026-3", "c4")
    fpf = json.dumps({"findings": [forwarded]}).encode()
    patched: dict[str, Any] = {}

    def patch_(m, url, h, b):
        patched[url.rsplit("/", 2)[-2]] = json.loads(b)
        return Response(200, b"{}", {})

    dojo_rows = [
        # held back this round, closed by the re-import: tagged so it doesn't read as fixed
        {"id": 1, "unique_id_from_tool": "p1:c1:CVE-2026-1", "tags": ["team-sysadm", "tier-p3"]},
        # held back before, already tagged: left alone
        {
            "id": 2,
            "unique_id_from_tool": "p1:c2:CVE-2026-2",
            "tags": ["held-back-client", "vulnflow-held-back"],
        },
        # forwarded again (reopened by the re-import): the held-back tags come off
        {
            "id": 3,
            "unique_id_from_tool": "p1:c4:CVE-2026-3",
            "date": "2026-12-01",
            "tags": ["held-back-debian-unimportant", "tier-p3", "vulnflow-held-back"],
        },
        # neither: a finding fixed for real, not touched
        {"id": 4, "unique_id_from_tool": "p1:c9:CVE-2026-8", "tags": []},
    ]
    t = FakeTransport(
        {
            "GET /api/v2/findings/": {"results": dojo_rows, "next": None},
            "PATCH /api/v2/findings/": patch_,
        }
    )
    held = {"p1:c1:CVE-2026-1": "debian-unimportant", "p1:c2:CVE-2026-2": "client"}
    updated, ranked = apply_tiers(
        DefectDojo("http://dd", "k", transport=t), 7, _held_project(), fpf,
        Ranker(inv.rules), held=held,
    )  # fmt: skip
    assert (updated, ranked) == (2, 1)
    assert patched["1"] == {
        "tags": ["held-back-debian-unimportant", "team-sysadm", "tier-p3", "vulnflow-held-back"]
    }
    assert patched["3"]["tags"] == ["tier-p4"]  # held-back tags off, tier as ranked
    assert set(patched) == {"1", "3"}


def test_dt_to_dojo_holds_back_debian_unimportant_and_records_it(inv, tmp_path):
    from vulnflow.holdback import FILE, HeldRecord
    from vulnflow.ranking import Ranker

    fpf = {"version": "1.2", "findings": [_held_finding("CVE-2026-1", "c1"),
                                          _held_finding("CVE-2026-3", "c4")]}  # fmt: skip

    def by_tag(m, url, h, b):
        if "/tag/team-sysadm" not in url:
            return Response(200, b"[]", {"X-Total-Count": "0"})
        row = {"uuid": "p1", "name": "container:app", "version": "1+h1", "active": True,
               "tags": [{"name": "team-sysadm"}]}  # fmt: skip
        return Response(200, json.dumps([row]).encode(), {"X-Total-Count": "1"})

    sent: list[bytes] = []
    patched: list[Any] = []

    def reimport(m, url, h, b):
        sent.append(b)
        return Response(200, json.dumps({"test_id": 7, "statistics": {}}).encode(), {})

    def patch_(m, url, h, b):
        patched.append((url, json.loads(b)))
        return Response(200, b"{}", {})

    t = FakeTransport(
        {
            "GET /api/v1/project/tag/": by_tag,
            "GET /export": fpf,
            "POST /reimport-scan/": reimport,
            "GET /api/v2/findings/": {
                "results": [{"id": 1, "unique_id_from_tool": "p1:c1:CVE-2026-1", "tags": []}],
                "next": None,
            },
            "PATCH /api/v2/findings/": patch_,
            "GET /api/v1/component/identity": [],  # no vulnflow-loaded: an older agent
        }
    )
    rep = dt_to_dojo(
        inv,
        DependencyTrack("http://dt", "k", transport=t),
        DefectDojo("http://dd", "k", transport=t),
        ranker=Ranker(inv.rules, record=[]),
        data_dir=tmp_path,
        tracker=_FakeDebTracker({"CVE-2026-1": "unimportant"}),
    )
    assert not rep.errors, rep.errors
    assert rep.done[0].endswith(", 1 held back (Debian unimportant: 1))")
    assert b"CVE-2026-3" in sent[0] and b"CVE-2026-1" not in sent[0]
    assert patched == [
        ("http://dd/api/v2/findings/1/",
         {"tags": ["held-back-debian-unimportant", "vulnflow-held-back"]}),
    ]  # fmt: skip
    rec = HeldRecord.load(tmp_path / FILE)
    assert rec.reason("c1", "CVE-2026-1") == "debian-unimportant" and len(rec.entries) == 1


def test_report_counts_held_back_findings_by_reason():
    from vulnflow.report import OpenFinding, findings_section

    def f(project, vuln, tier):
        return OpenFinding("users", project, "1", "curl", "8.1", vuln, "HIGH", tier)

    shown, held, client = (
        f("container:a", "CVE-1", 2),
        f("container:a", "CVE-2", 2),
        f("host:mbp", "CVE-3", 2),
    )
    current = {x.key: x for x in (shown, held, client)}
    s = findings_section(
        {}, current, set(), weekly=False, hidden={held.key, client.key},
        held={"debian-unimportant": 1},
    )  # fmt: skip
    text = " ".join(b.text for b in s.blocks if hasattr(b, "text"))
    assert "1 open findings on clients" in text
    assert "1 held back (Debian unimportant: 1): findings that can't affect us" in text
    assert "**1** new" in text


def test_priorities_leave_out_held_back_findings(tmp_path, monkeypatch, capsys):
    from vulnflow.__main__ import main
    from vulnflow.holdback import FILE, Held, write

    inv_file = tmp_path / "inv.toml"
    inv_file.write_text(TEAMS_TOML, encoding="utf-8")
    (tmp_path / "machines.toml").write_text(MACHINES_TOML, encoding="utf-8")
    rows = [
        _ranked(project="container:a", vuln_id="CVE-1", tier=2, kev=False, component_uuid="c1"),
        _ranked(project="container:a", vuln_id="CVE-2", tier=2, kev=True, component_uuid="c2"),
        _ranked(project="container:a", vuln_id="CVE-3", tier=2, kev=False, component_uuid="c3"),
    ]
    monkeypatch.setattr("vulnflow.ranking.rank_findings", lambda *a, **k: list(rows))
    monkeypatch.setattr(
        "vulnflow.__main__._dtrack",
        lambda required=False: DependencyTrack("http://dt", "k", transport=FakeTransport({})),
    )
    # CVE-2 was held back while it wasn't in KEV yet: KEV now shows it anyway
    write(
        tmp_path / FILE,
        {f"c{i}|CVE-{i}": Held("p", "container:a", "sysadm", "debian-unimportant") for i in (1, 2)},
        set(),
    )
    (tmp_path / ".env").write_text("")
    args = ["--env-file", str(tmp_path / ".env"), "--inventory", str(inv_file), "--data-dir",
            str(tmp_path), "--machines", str(tmp_path / "machines.toml")]  # fmt: skip
    assert main([*args, "priorities", "--json"]) == 0
    out = capsys.readouterr()
    assert [r["vuln_id"] for r in json.loads(out.out)] == ["CVE-2", "CVE-3"]
    assert main([*args, "priorities"]) == 0
    assert "1 held back (Debian unimportant: 1): --all lists them" in capsys.readouterr().err
    assert main([*args, "priorities", "--all", "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 3


# ---- govulncheck on Go binaries in containers (#225, phase 2) ------------------------------


def _tar_of(files: dict[str, bytes]) -> bytes:
    import io
    import tarfile

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _go_comp(name: str, version: str, path: str) -> dict[str, Any]:
    return {
        "name": name,
        "version": version,
        "purl": f"pkg:golang/{name}@{version}",
        "properties": [{"name": "syft:location:0:path", "value": path.lstrip("/")}],
    }


def test_agent_container_go_check_changed_binary_counts_only_as_the_image_build(tmp_path, monkeypatch):
    """forgejo's startup chowns its binary, so docker diff marks it changed (C): it's
    checked, and counts only when its build info is what syft found in the image. A
    deleted (D) binary is unscanned with its own note."""
    agent = load_agent()
    text, net = "golang.org/x/text", "golang.org/x/net"
    gvc = tmp_path / "govulncheck"
    gvc.write_text("#!/bin/sh\n")
    gvc.chmod(0o755)
    same = [("forgejo.org", "v1.0.0"), (text, "v0.3.0")]
    docs = [
        {"components": [_go_comp(m, v, "/app/same") for m, v in same]},
        {"components": [_go_comp(net, "v0.3.0", "/app/rebuilt")]},
        {"components": [_go_comp("golang.org/x/sys", "v0.2.0", "/app/gone")]},
    ]
    sbom = agent.merge_boms(docs)
    builds = {
        # stdlib comes with govulncheck's go_version; syft doesn't always list it
        "/app/same": same,
        "/app/rebuilt": [(net, "v0.4.0")],  # another build: syft's components don't apply
    }
    sources: dict[str, str] = {}

    def fake_run(argv, timeout=0, stdout_file=None, **kw):
        if argv[1] == "diff":
            return 0, "C /app\nC /app/same\nC /app/rebuilt\nD /app/gone\n", ""
        if argv[1] == "cp":
            path = argv[-2].split(":", 1)[1]
            assert path != "/app/gone"
            stdout_file.write(_tar_of({"bin": path.encode()}))
            return 0, "", ""
        path = Path(argv[-1]).read_text()
        sources[argv[-1]] = path
        mods = [{"path": m, "version": v} for m, v in builds[path]]
        sb = json.dumps({"SBOM": {"go_version": "go1.26.11", "modules": mods, "roots": ["x"]}})
        out = _govulncheck_out([("GO-2022-1059", text, f"{text}/language", "")])
        return 0, sb + "\n" + out, ""

    monkeypatch.setattr(agent, "run", fake_run)
    monkeypatch.setattr(agent, "which", lambda tool: f"/usr/bin/{tool}")
    monkeypatch.setattr(agent, "govulndb", lambda cache, now: tmp_path / "db")
    monkeypatch.setattr(agent, "ARCHIVE_DIR", str(tmp_path))
    notes = agent.container_go_check({"govulncheck": str(gvc)}, "docker", ["c0ffee"], docs, sbom)
    assert notes[0] == "govulncheck: 2 Go module(s) checked in 2 binary(ies)"
    assert sorted(notes[1:]) == [
        "govulncheck /app/gone: deleted in the running container",
        "govulncheck /app/rebuilt: changed in the running container, and not the image's build",
    ]
    assert sorted(sources.values()) == ["/app/rebuilt", "/app/same"]
    props = {
        c["name"]: {p["name"] for p in c.get("properties") or [] if "govulncheck" in p["name"]}
        for c in sbom["components"]
    }
    assert props[text] == {"vulnflow:govulncheck:scanned", "vulnflow:govulncheck:GO-2022-1059"}
    assert props["forgejo.org"] == {"vulnflow:govulncheck:scanned"}
    assert props[net] == set() and props["golang.org/x/sys"] == set()


def test_agent_same_build():
    agent = load_agent()
    msgs = [{"SBOM": {"go_version": "go1.26.11", "modules": [{"path": "m", "version": "v1.2.0"}]}}]
    assert agent.same_build(msgs, {("m", "1.2.0")})
    assert agent.same_build(msgs, {("m", "1.2.0"), ("stdlib", "1.26.11")})
    assert not agent.same_build(msgs, {("m", "1.2.0"), ("stdlib", "1.26.10")})
    assert not agent.same_build(msgs, {("m", "1.1.0")})
    assert not agent.same_build(msgs, set())  # syft found no module there: not the same
    assert not agent.same_build(msgs, {("m", "1.2.0"), ("n", "1.0.0")})
    assert not agent.same_build([{"config": {}}], {("m", "1.2.0")})  # no build info


def test_agent_container_go_check_copies_binaries_out_and_skips_changed_ones(tmp_path, monkeypatch):
    agent = load_agent()
    text = "golang.org/x/text"
    gvc = tmp_path / "govulncheck"
    gvc.write_text("#!/bin/sh\n")
    gvc.chmod(0o755)
    docs = [
        {"components": [_go_comp(text, "v0.3.0", "/usr/bin/app")]},
        {"components": [_go_comp("golang.org/x/net", "v0.1.0", "/usr/local/bin/patched")]},
        {"components": [_go_comp("golang.org/x/sys", "v0.2.0", "/usr/bin/two")]},
    ]
    sbom = agent.merge_boms(docs)
    tars = {
        "/usr/bin/app": _tar_of({"app": b"\x7fELF app"}),
        "/usr/bin/two": _tar_of({"a": b"x", "b": b"y"}),  # not one file: unscanned
    }
    calls: list[tuple[list[str], dict[str, Any]]] = []
    checked: list[bytes] = []

    def fake_run(argv, timeout=0, stdout_file=None, **kw):
        calls.append((list(argv), kw))
        if argv[1] == "diff":
            # replaced at runtime: not the binary syft found in the image
            return 0, "C /usr\nC /usr/local/bin\nA /usr/local/bin/patched\n", ""
        if argv[1] == "cp":
            src = argv[-2]
            assert argv[-1] == "-" and src.startswith("c0ffee:")
            assert (argv[2] == "-L") == argv[0].endswith("docker")  # podman's cp has no -L
            stdout_file.write(tars[src.split(":", 1)[1]])
            return 0, "", ""
        assert argv[0] == str(gvc)
        checked.append(Path(argv[-1]).read_bytes())
        return 0, _govulncheck_out([("GO-2022-1059", text, f"{text}/language", "")]), ""

    monkeypatch.setattr(agent, "run", fake_run)
    monkeypatch.setattr(agent, "which", lambda tool: f"/usr/bin/{tool}")
    monkeypatch.setattr(agent, "govulndb", lambda cache, now: tmp_path / "db")
    monkeypatch.setattr(agent, "ARCHIVE_DIR", str(tmp_path))
    notes = agent.container_go_check({"govulncheck": str(gvc)}, "docker", ["c0ffee"], docs, sbom)
    assert notes[0] == "govulncheck: 1 Go module(s) checked in 1 binary(ies)"
    assert sorted(notes[1:]) == [
        "govulncheck /usr/bin/two: cp /usr/bin/two: not one regular file of at most 512 MB",
        "govulncheck /usr/local/bin/patched: added in the running container, not the image's binary",
    ]
    assert checked == [b"\x7fELF app"]  # govulncheck read the copy, by its data
    props = {
        c["name"]: {p["name"] for p in c.get("properties") or [] if "govulncheck" in p["name"]}
        for c in sbom["components"]
    }
    assert props[text] == {"vulnflow:govulncheck:scanned", "vulnflow:govulncheck:GO-2022-1059"}
    assert props["golang.org/x/net"] == set() and props["golang.org/x/sys"] == set()
    assert not any(c[0][1] in ("exec", "run", "start") for c in calls)  # nothing ran inside
    assert list(tmp_path.glob("vulnflow-go-*")) == []  # the copies are gone

    # root's podman: its cp has no -L (podman 5.4.2), so none is passed
    calls.clear()
    tars["/usr/bin/app"] = _tar_of({"app": b"\x7fELF app"})
    notes = agent.container_go_check({"govulncheck": str(gvc)}, "podman", ["c0ffee"], docs[:1], sbom)
    assert notes == ["govulncheck: 1 Go module(s) checked in 1 binary(ies)"]
    cp = next(c[0] for c in calls if c[0][1] == "cp")
    assert cp == ["/usr/bin/podman", "cp", "c0ffee:/usr/bin/app", "-"]

    # rootless podman needs root to act for the user: not from a user instance
    assert agent.container_go_check({"govulncheck": str(gvc)}, "podman@ann", ["c1"], docs, sbom) == [
        "govulncheck: rootless podman needs the root instance"
    ]


def test_agent_container_go_check_rootless_podman_runs_as_its_user(tmp_path, monkeypatch):
    """A rootless container is its user's: podman diff and cp, reading the tar and
    govulncheck run as them, never as root; the tar is created in root's directory and
    handed over by descriptor, the copy is written in theirs."""
    import pwd

    agent = load_agent()
    me = pwd.getpwuid(os.getuid())
    text = "golang.org/x/text"
    gvc = tmp_path / "govulncheck"
    gvc.write_text("#!/bin/sh\n")
    gvc.chmod(0o755)
    docs = [{"components": [_go_comp(text, "v0.3.0", "/bin/grafana")]}]
    sbom = agent.merge_boms(docs)
    seen: list[tuple[str, Any]] = []

    def fake_run(argv, timeout=0, stdout_file=None, **kw):
        who = kw.get("user")
        if argv[1:2] == ["diff"]:
            seen.append(("diff", who))
            return 0, "", ""
        if argv[1:2] == ["cp"]:
            seen.append(("cp", who))
            assert argv == ["/usr/bin/podman", "cp", "ab12:/bin/grafana", "-"]  # no -L
            stdout_file.write(_tar_of({"grafana": b"\x7fELF grafana"}))
            return 0, "", ""
        if "--extract-one" in argv:
            seen.append(("extract", who))
            tar, dest = Path(argv[-2]), Path(argv[-1])
            assert tar.parent != dest.parent  # the tar in root's directory, the copy in theirs
            return agent.main(argv[3:]), "", ""
        seen.append(("govulncheck", who))
        assert Path(argv[-1]).read_bytes() == b"\x7fELF grafana"
        return 0, _govulncheck_out([("GO-2022-1059", text, f"{text}/language", "")]), ""

    monkeypatch.setattr(agent, "run", fake_run)
    monkeypatch.setattr(agent, "which", lambda tool: f"/usr/bin/{tool}")
    monkeypatch.setattr(agent, "govulndb", lambda cache, now: tmp_path / "db")
    monkeypatch.setattr(agent, "ARCHIVE_DIR", str(tmp_path))
    monkeypatch.setattr(agent, "_untrusted_by", lambda path: None)  # root's own govulncheck
    monkeypatch.setattr(agent.os, "geteuid", lambda: 0)
    monkeypatch.setattr(agent.pwd, "getpwnam", lambda name: me)
    notes = agent.container_go_check({"govulncheck": str(gvc)}, "podman@ann", ["ab12"], docs, sbom)
    assert notes == ["govulncheck: 1 Go module(s) checked in 1 binary(ies)"]
    assert seen == [("diff", me.pw_uid), ("cp", me.pw_uid), ("extract", me.pw_uid),
                    ("govulncheck", me.pw_uid)]  # fmt: skip
    assert list(tmp_path.glob("vulnflow-go-*")) == []

    # a govulncheck root can't trust is not run for a rootless container
    monkeypatch.setattr(agent, "_untrusted_by", lambda path: me.pw_uid)
    assert agent.container_go_check({"govulncheck": str(gvc)}, "podman@ann", ["ab12"], docs, sbom) == [
        f"govulncheck: {gvc} is not root's; rootless podman not checked"
    ]


def test_agent_extract_one_reads_only_one_regular_file(tmp_path):
    agent = load_agent()
    tar = tmp_path / "x.tar"
    tar.write_bytes(_tar_of({"../../etc/evil": b"data"}))
    assert agent.main(["--extract-one", str(tar), str(tmp_path / "out")]) == 0
    assert (tmp_path / "out").read_bytes() == b"data" and not (tmp_path.parent / "etc").exists()
    tar.write_bytes(_tar_of({"a": b"1", "b": b"2"}))
    assert agent.main(["--extract-one", str(tar), str(tmp_path / "out2")]) == 1


def test_agent_govulncheck_never_runs_as_root(tmp_path, monkeypatch):
    agent = load_agent()
    gvc = tmp_path / "govulncheck"
    gvc.write_text("#!/bin/sh\n")
    gvc.chmod(0o755)
    import pwd

    me = pwd.getpwuid(os.getuid())
    nobody = pwd.getpwnam("nobody")
    assert agent.govulncheck_runner(str(gvc)) == (str(gvc), {})  # as a user: itself
    monkeypatch.setattr(agent.os, "geteuid", lambda: 0)
    assert agent.cache_dir() == Path(agent.ROOT_CACHE)
    # root may trust it: as nobody
    monkeypatch.setattr(agent, "_untrusted_by", lambda p: None)
    assert agent.govulncheck_runner(str(gvc))[1]["user"] == nobody.pw_uid
    # someone else's (linuxbrew's): as that user, who could replace it anyway
    monkeypatch.setattr(agent, "_untrusted_by", lambda p: me.pw_uid)
    assert agent.govulncheck_runner(str(gvc))[1]["user"] == me.pw_uid
    # root's, but writable by others: refused
    monkeypatch.setattr(agent, "_untrusted_by", lambda p: 0)
    with pytest.raises(agent.ScanError, match="writable by others"):
        agent.govulncheck_runner(str(gvc))
    with pytest.raises(agent.ScanError, match="not found"):
        agent.govulncheck_runner(str(tmp_path / "none"))


def test_agent_configs_carry_govulncheck_for_containers(tmp_path):
    from vulnflow.machines import agent_config, agent_root_config

    toml = MACHINES_TOML.replace(
        'scans = ["system"]\nversion = "pinned-1"',
        'scans = ["containers"]\ncontainers_as = "root"\ngovulncheck = "/usr/local/bin/govulncheck"',
    )
    inv, m = load_estate(tmp_path, toml)
    url = "http://dt"
    host = next(h for h in m.hosts.values() if h.govulncheck)
    root = agent_root_config(host, m, inv, url)
    assert root is not None and root["govulncheck"] == "/usr/local/bin/govulncheck"
    assert "govulncheck" not in agent_config(host, m, inv, url)  # nothing left for the user


def test_go_reach_and_backports_skip_a_component_an_upload_replaced(inv, tmp_path):
    """Seen live 2026-12-08 while agents were redeployed: an upload replaced the project's
    components between listing its findings and reading a component's properties, and DT
    answered 404. That is no error: nothing is decided for it, the next round reads the
    new component."""
    from vulnflow.brewfix import backports
    from vulnflow.goreach import reach

    projects = [{"uuid": "p1", "name": "container:app", "version": "1+h1", "active": True,
                 "tags": [{"name": "team-sysadm"}]}]  # fmt: skip

    def finding(uuid, purl, vid):
        return {"component": {"uuid": uuid, "name": "x", "version": "1", "purl": purl},
                "vulnerability": {"uuid": f"v-{vid}", "vulnId": vid}, "analysis": {}}  # fmt: skip

    findings = {"p1": [finding("c-go", "pkg:golang/golang.org/x/net@v0.60.0", "GO-2026-1"),
                       finding("c-brew", "pkg:generic/jq@1.7", "CVE-2026-2")]}  # fmt: skip
    fake = FakePortfolio(projects, findings, {"c-go": None, "c-brew": None})
    dt = DependencyTrack("http://dt", "k", transport=fake)
    gr = reach(inv, dt, apply=True, ledger=tmp_path / "ignored.jsonl")
    assert (gr.errors, gr.written, gr.gone) == ([], [], 1)
    br = backports(inv, dt, apply=True, ledger=tmp_path / "ignored.jsonl")
    assert (br.errors, br.written, br.gone) == ([], [], 1)
    # any other failure is still an error
    with pytest.raises(Exception, match="HTTP 500"):
        DependencyTrack(
            "http://dt", "k", transport=FakeTransport({"GET /api/v1/component/": Response(500, b"", {})})
        ).component_properties_or_none("c1")


# ---- loaded libraries in containers (#225, phase 3) -----------------------------------------


def _syft_json(*pkgs: tuple[str, list[str]], deps: tuple[tuple[str, str], ...] = ()) -> dict[str, Any]:
    """syft-json with these packages (id = purl) and `dependency-of` relationships
    (provider, dependent), as syft v1.57.2 writes them: parent provides, child depends."""
    return {
        "artifacts": [
            {"id": purl, "purl": purl, "type": "deb", "metadata": {"files": [{"path": f} for f in fs]}}
            for purl, fs in pkgs
        ],
        "artifactRelationships": [{"parent": a, "child": b, "type": "dependency-of"} for a, b in deps],
    }


def test_agent_package_files_only_shared_library_packages():
    agent = load_agent()
    ssl = "pkg:deb/debian/libssl3t64@3.5.1-1?arch=amd64&distro=debian-13"
    doc = _syft_json(
        (ssl, ["/usr/lib/x86_64-linux-gnu/libssl.so.3", "/usr/share/doc/libssl3t64/copyright"]),
        ("pkg:deb/debian/zlib1g@1.3?arch=amd64", ["/lib/x86_64-linux-gnu/libz.so.1.3"]),
        ("pkg:deb/debian/ca-certificates@2025", ["/usr/sbin/update-ca-certificates"]),  # no .so
        ("pkg:apk/alpine/musl@1.2.5-r10", ["lib/ld-musl-x86_64.so.1"]),  # apk: relative
        ("pkg:deb/debian/python3-foo@1", ["/usr/lib/python3/dist-packages/foo/sox.py"]),
        # a language package's library loads on import: never judged
        ("pkg:pypi/orjson@3.13.0", ["/usr/lib/python3/site-packages/orjson/orjson.so"]),
    )
    files = agent.package_files(doc)
    assert sorted(files) == [
        "pkg:apk/alpine/musl@1.2.5-r10",
        ssl,
        "pkg:deb/debian/zlib1g@1.3?arch=amd64",
    ]
    assert files["pkg:deb/debian/zlib1g@1.3?arch=amd64"] == {"/usr/lib/x86_64-linux-gnu/libz.so.1.3"}
    assert files["pkg:apk/alpine/musl@1.2.5-r10"] == {"/usr/lib/ld-musl-x86_64.so.1"}
    assert agent.purl_key(ssl) == "pkg:deb/debian/libssl3t64@3.5.1-1"


def test_agent_on_demand_files():
    agent = load_agent()
    yes = [
        "/usr/bin/ffmpeg",
        "/usr/sbin/nginx",
        "/usr/libexec/git-core/git-remote-http",
        "/usr/lib/git-core/git-remote-http",  # a helper: no extension
        "/usr/lib/python3/dist-packages/lxml/etree.so",
        "/usr/lib/python3.13/lib-dynload/_ssl.cpython-313-x86_64-linux-gnu.so",
        "/usr/share/perl5/Net/FTP.pm",
        "/usr/lib/x86_64-linux-gnu/perl/5.40/auto/POSIX/POSIX.so",
        "/usr/lib/x86_64-linux-gnu/security/pam_unix.so",  # a PAM module
        "/usr/lib/x86_64-linux-gnu/ossl-modules/legacy.so",  # an OpenSSL provider
        "/usr/lib/ld-musl-x86_64.so.1",  # the dynamic loader
    ]
    no = [
        "/usr/lib/x86_64-linux-gnu/libxml2.so.2.9.14",
        "/usr/lib/libz.so.1.3",
        "/usr/local/lib/libfoo.so.1",
        "/usr/share/doc/libxml2/copyright",
        "/usr/lib/x86_64-linux-gnu/gconv/gconv-modules.cache",
        "/etc/ssl/openssl.cnf",
    ]
    assert [p for p in yes if not agent._on_demand(p)] == []
    assert [p for p in no if agent._on_demand(p)] == []


def test_agent_package_graph_and_on_demand():
    """mealie: libavformat (an ffmpeg library) needs libxml2 and ffmpeg needs libavformat;
    ffmpeg runs only when a recipe is imported from a video, so libxml2 may load between
    samples. libgdbm is needed by nothing that runs on demand."""
    agent = load_agent()
    xml, avf = "pkg:deb/debian/libxml2@2.9", "pkg:deb/debian/libavformat61@7"
    ffm = "pkg:deb/debian/ffmpeg@7"
    gdbm, app = "pkg:deb/debian/libgdbm6t64@1.24", "pkg:deb/debian/app@1"
    doc = _syft_json(
        (xml, ["/usr/lib/x86_64-linux-gnu/libxml2.so.2"]),
        (avf, ["/usr/lib/x86_64-linux-gnu/libavformat.so.61"]),
        (ffm, ["/usr/bin/ffmpeg", "/usr/bin/ffprobe"]),
        (gdbm, ["/usr/lib/x86_64-linux-gnu/libgdbm.so.6"]),
        (app, ["/usr/bin/app"]),
        deps=((xml, avf), (avf, ffm), (gdbm, gdbm), (xml, "unknown-id")),
    )
    entries, needed_by, deps = agent.package_graph(doc)
    assert deps and entries == {ffm: {"/usr/bin/ffmpeg", "/usr/bin/ffprobe"}, app: {"/usr/bin/app"}}
    assert needed_by == {xml: {avf}, avf: {ffm}}  # no self or unknown edges
    files = agent.PackageFiles()
    files.packages, files.entries, files.needed_by = agent.package_files(doc), entries, needed_by
    assert files.on_demand(xml, set()) and files.on_demand(avf, set())
    assert not files.on_demand(gdbm, set())
    # ffmpeg running (its executable mapped): sampled, so its libraries would be seen
    assert not files.on_demand(xml, {"/usr/bin/ffmpeg", "/usr/bin/ffprobe"})
    # a cycle ends
    files.needed_by = {xml: {avf}, avf: {xml}}
    assert not files.on_demand(xml, set())
    assert agent.package_graph({"artifacts": []}) == ({}, {}, False)


def test_agent_loaded_rule_matches_the_server():
    from vulnflow import holdback

    agent = load_agent()
    assert agent.LOADED_RULE == holdback.LOADED_RULE
    assert agent.OS_PURLS == holdback.LOADED_PURLS


def test_agent_separate_healthcheck():
    agent = load_agent()
    sep = agent.separate_healthcheck
    assert sep(None, {"/app"}) == "" and sep({"Test": ["NONE"]}, {"/app"}) == ""
    # seen on hetzner: CMD python ... in a container whose process is python3.11
    assert sep({"Test": ["CMD", "python", "-c", "x"]}, {"/app/run.sh", "/usr/bin/python3.11"}) == ""
    assert sep({"Test": ["CMD", "/bin/node_exporter", "--x"]}, {"/bin/node_exporter"}) == ""
    assert sep({"Test": ["CMD", "/usr/bin/miniflux", "-healthcheck"]}, {"miniflux"}) == ""
    assert sep({"Test": ["CMD", "curl", "-f", "http://x"]}, {"/app"}) == "healthcheck runs curl"
    assert sep({"Test": ["CMD", "python"]}, {"/usr/bin/python-foo"}) == "healthcheck runs python"
    assert sep({"Test": ["CMD-SHELL", "wget -q x || exit 1"]}, {"/app"}) == (
        "healthcheck runs wget -q x || exit 1"
    )


def test_agent_mapped_paths():
    agent = load_agent()
    maps = "\n".join(
        [
            "55d0-55d2 r--p 00000000 00:3a 123 /usr/lib/libc.so.6",
            "55d2-55d3 r-xp 00000000 00:3a 124 /lib/x86_64-linux-gnu/libz.so.1.3",
            "55d3-55d4 r--p 00000000 00:3a 125 /usr/lib/libold.so.1 (deleted)",
            "55d4-55d5 rw-p 00000000 00:00 0 ",
            "7ffd-7ffe rw-p 00000000 00:00 0 [stack]",
            "7ffe-7fff rw-s 00000000 00:01 9 /dev/zero (deleted)",
            "7fff-8000 r--p 00000000 00:3a 126 /opt/my app/lib x.so",
        ]
    )
    assert agent.mapped_paths(maps) == {
        "/usr/lib/libc.so.6",
        "/usr/lib/x86_64-linux-gnu/libz.so.1.3",
        "/usr/lib/libold.so.1",
        "/opt/my app/lib x.so",
    }


def test_agent_container_pids(tmp_path):
    agent = load_agent()
    a, b = "a" * 64, "b" * 64
    for pid, cg in (
        ("10", f"0::/system.slice/docker-{a}.scope\n"),
        ("11", f"0::/user.slice/user-1000.slice/user@1000.service/libpod-{b}.scope/container\n"),
        ("12", f"0::/system.slice/docker-{a}.scope\n"),
        ("13", "0::/system.slice/sshd.service\n"),
    ):
        (tmp_path / pid).mkdir()
        (tmp_path / pid / "cgroup").write_text(cg)
    (tmp_path / "self").mkdir()
    (tmp_path / "14").mkdir()  # ended: no cgroup to read
    got = agent.container_pids({a, b}, tmp_path)
    assert {k: sorted(v) for k, v in got.items()} == {a: [10, 12], b: [11]}


def test_agent_record_sample_history_trigger_and_pruning():
    agent = load_agent()
    day = 86400
    old: dict[str, Any] = {"first": 0, "samples": 3, "last": 0, "paths": {}}
    state: dict[str, Any] = {"format": 1, "images": {"sha256:old": old}}
    containers = {"c1": ("sha256:img", ""), "c2": ("sha256:img", "healthcheck runs curl")}
    t0 = 40 * day
    assert agent.record_sample(state, containers, {"c1": {"/a.so"}, "c2": {"/b.so"}}, t0) == []
    e = state["images"]["sha256:img"]
    assert e["samples"] == 1 and e["first"] == t0 and set(e["paths"]) == {"/a.so", "/b.so"}
    assert e["unjudged"] == "healthcheck runs curl"
    assert "sha256:old" not in state["images"]  # not seen for over 30 days
    # a new file within the first 7 days: no trigger
    assert agent.record_sample(state, {"c1": ("sha256:img", "")}, {"c1": {"/c.so"}}, t0 + day) == []
    # after 7 days, a file not seen before: the image may have a held-back package loaded now
    later = t0 + 8 * day
    assert agent.record_sample(state, {"c1": ("sha256:img", "")}, {"c1": {"/a.so"}}, later) == []
    got = agent.record_sample(state, {"c1": ("sha256:img", "")}, {"c1": {"/d.so"}}, later + 1)
    assert got == ["sha256:img"]
    assert e["samples"] == 4 and e["paths"]["/a.so"] == later
    assert e["unjudged"] == "healthcheck runs curl"  # stays for the image's life


def _loaded_state(image: str, samples: int, paths: list[str], **extra: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {"first": 1764547200, "last": 1765152000, "samples": samples}
    entry |= {"paths": {p: 1 for p in paths}} | extra
    return {"format": 1, "images": {image: entry}}


def test_agent_loaded_component():
    agent = load_agent()
    files = agent.PackageFiles()
    files.packages = {
        "pkg:deb/debian/libssl3t64@3.5.1-1?arch=amd64": {"/usr/lib/libssl.so.3"},
        "pkg:deb/debian/libc6@2.41-12?arch=amd64": {"/usr/lib/libc.so.6", "/usr/lib/libm.so.6"},
        "pkg:deb/debian/libcurl4t64@8.14.1-2?arch=amd64": {"/usr/lib/libcurl.so.4"},
    }
    state = _loaded_state("sha256:img", 5, ["/usr/lib/libm.so.6"])
    comp, note = agent.loaded_component(files, "sha256:img", state)
    props = {p["name"]: p["value"] for p in comp["properties"]}
    assert comp["type"] == "data" and comp["name"] == "vulnflow-loaded" and "purl" not in comp
    assert props == {
        "vulnflow:loaded:window": "5 2025-12-01 2025-12-08",
        "vulnflow:loaded:rule": "2",
        "vulnflow:loaded:judged": "3",
        "vulnflow:loaded:never:0": " ".join(
            ["pkg:deb/debian/libcurl4t64@8.14.1-2", "pkg:deb/debian/libssl3t64@3.5.1-1"]
        ),
    }
    assert note == "loaded: 2 of 3 package(s) never seen loaded in 5 sample(s)"

    # curl needed by a program that isn't running: it may load between samples
    curl = "pkg:deb/debian/libcurl4t64@8.14.1-2?arch=amd64"
    files.needed_by = {curl: {"pkg:deb/debian/curl@8.14.1-2"}}
    files.entries = {"pkg:deb/debian/curl@8.14.1-2": {"/usr/bin/curl"}}
    comp, note = agent.loaded_component(files, "sha256:img", state)
    props = {p["name"]: p["value"] for p in comp["properties"]}
    assert props["vulnflow:loaded:never:0"] == "pkg:deb/debian/libssl3t64@3.5.1-1"
    assert note == (
        "loaded: 1 of 3 package(s) never seen loaded in 5 sample(s), 1 more could load on demand"
    )
    files.needed_by, files.entries = {}, {}

    # no sample of the image yet: nothing for the server to judge
    assert agent.loaded_component(files, "sha256:other", state) == (
        None,
        "loaded: no sample of this image yet",
    )
    unjudged = _loaded_state("sha256:img", 5, [], unjudged="healthcheck runs curl")
    comp, note = agent.loaded_component(files, "sha256:img", unjudged)
    assert {p["name"]: p["value"] for p in comp["properties"]} == {
        "vulnflow:loaded:window": "5 2025-12-01 2025-12-08",
        "vulnflow:loaded:unjudged": "healthcheck runs curl",
    }
    rootless = agent.PackageFiles()
    rootless.error = "rootless podman: not judged yet"
    _, note = agent.loaded_component(rootless, "sha256:img", state)
    assert note == "loaded: not judged (rootless podman: not judged yet)"

    # long lists are split over properties of at most 1000 characters
    many = agent.PackageFiles()
    many.packages = {f"pkg:deb/debian/lib{i:03d}@{'1' * 40}": {f"/l{i}.so"} for i in range(60)}
    comp, _ = agent.loaded_component(many, "sha256:img", state)
    chunks = [p["value"] for p in comp["properties"] if ":never:" in p["name"]]
    assert len(chunks) > 1 and all(len(c) <= 1000 for c in chunks)
    assert len(" ".join(chunks).split()) == 60


def test_agent_syft_writes_the_file_lists_in_the_same_run(tmp_path, monkeypatch):
    agent = load_agent()
    monkeypatch.setattr(agent, "which", lambda tool: "/usr/bin/syft")
    monkeypatch.setattr(agent, "ARCHIVE_DIR", str(tmp_path))
    ssl = "pkg:deb/debian/libssl3t64@3.5.1-1"
    argvs: list[list[str]] = []

    def fake_run(argv, timeout=0, **kw):
        argvs.append(list(argv))
        out = next(x.split("=", 1)[1] for x in argv if x.startswith("syft-json="))
        curl = ("pkg:deb/debian/curl@8", ["/usr/bin/curl"])
        doc = _syft_json((ssl, ["/usr/lib/libssl.so.3"]), curl, deps=deps)
        Path(out).write_text(json.dumps(doc))
        return 0, json.dumps({"bomFormat": "CycloneDX", "components": []}), ""

    monkeypatch.setattr(agent, "run", fake_run)
    deps: tuple[tuple[str, str], ...] = ((ssl, "pkg:deb/debian/curl@8"),)
    files = agent.PackageFiles()
    agent.syft("docker:sha256:img", files=files)
    assert files.packages == {ssl: {"/usr/lib/libssl.so.3"}} and files.error == ""
    assert files.needed_by == {ssl: {"pkg:deb/debian/curl@8"}}
    assert files.entries == {"pkg:deb/debian/curl@8": {"/usr/bin/curl"}}
    # no dependencies at all (an old syft): nothing could be on demand, so not judged
    deps = ()
    files = agent.PackageFiles()
    agent.syft("docker:sha256:img", files=files)
    assert files.error == "syft-json has no package dependencies"
    assert argvs[0][:6] == ["/usr/bin/syft", "scan", "docker:sha256:img", "-o", "cyclonedx-json", "-o"]


def test_agent_sample_writes_the_history_and_starts_the_agent(tmp_path, monkeypatch):
    agent = load_agent()
    proc = tmp_path / "proc"
    cid = "c" * 64
    (proc / "7").mkdir(parents=True)
    (proc / "7" / "cgroup").write_text(f"0::/system.slice/docker-{cid}.scope\n")
    (proc / "7" / "maps").write_text("1-2 r--p 0 00:3a 1 /usr/lib/libc.so.6\n")
    state = tmp_path / "lib" / "loaded.json"
    monkeypatch.setattr(agent.sys, "platform", "linux")
    monkeypatch.setattr(agent.os, "geteuid", lambda: 0)
    check = {"Test": ["CMD", "curl", "http://x"]}
    monkeypatch.setattr(agent, "sample_containers", lambda: ({cid: ("sha256:img", check, "/app")}, []))
    monkeypatch.setattr(agent, "ROOT_CONFIG", tmp_path / "none.json")
    started: list[list[str]] = []

    def fake_run(argv, timeout=0, **kw):
        started.append(list(argv))
        return 0, "", ""

    monkeypatch.setattr(agent, "run", fake_run)
    assert agent.sample(proc, state) == 0
    doc = json.loads(state.read_text())
    assert doc["images"]["sha256:img"]["samples"] == 1
    assert list(doc["images"]["sha256:img"]["paths"]) == ["/usr/lib/libc.so.6"]
    assert doc["images"]["sha256:img"]["unjudged"] == "healthcheck runs curl"
    assert state.stat().st_mode & 0o777 == 0o644  # the user instance reads it
    assert started == []
    # 8 days later a library shows up for the first time: the agent runs now, not tomorrow
    doc["images"]["sha256:img"]["first"] -= 8 * 86400
    state.write_text(json.dumps(doc))
    (proc / "7" / "maps").write_text("1-2 r--p 0 00:3a 1 /usr/lib/libssl.so.3\n")
    assert agent.sample(proc, state) == 0
    assert started == [["systemctl", "start", "--no-block", "vulnflow-agent.service"]]


def test_agent_collect_containers_adds_the_loaded_component(tmp_path, monkeypatch):
    agent = load_agent()
    state = tmp_path / "loaded.json"
    state.write_text(json.dumps(_loaded_state("sha256:img", 4, ["/usr/lib/libc.so.6"])))
    monkeypatch.setattr(agent, "LOADED_STATE", state)
    monkeypatch.setattr(
        agent, "running_images", lambda: ([("docker", "app:1.0", "sha256:img", "c1")], [])
    )

    def fake_scan(source, ref, image_id="", files=None):
        files.packages = {
            "pkg:deb/debian/libc6@2.41": {"/usr/lib/libc.so.6"},
            "pkg:deb/debian/libcurl4@8": {"/usr/lib/libcurl.so.4"},
        }
        return [
            {"components": [{"name": "libc6", "version": "2.41", "purl": "pkg:deb/debian/libc6@2.41"}]}
        ]

    monkeypatch.setattr(agent, "scan_image", fake_scan)
    results, errors = agent.collect_containers({"host": "h1", "containers": {"tags": []}})
    assert errors == []
    comp = next(c for c in results[0].sbom["components"] if c["name"] == "vulnflow-loaded")
    props = {p["name"]: p["value"] for p in comp["properties"]}
    assert props["vulnflow:loaded:never:0"] == "pkg:deb/debian/libcurl4@8"
    assert results[0].notes == ["loaded: 1 of 2 package(s) never seen loaded in 4 sample(s)"]


# ---- not-loaded hold-back and the slimming section (#225 phase 3) --------------------------


class _FakeLoadedDT:
    """components_named + component_properties_or_none, as DT 5.2.2 returns them: a
    property `vulnflow:loaded:window` arrives as group `vulnflow`, name `loaded:window`."""

    def __init__(self, props: dict[str, list[tuple[str, str]]]):
        self.props = props
        self.calls: list[str] = []

    def components_named(self, project_uuid: str, name: str) -> list[dict[str, Any]]:
        self.calls.append(project_uuid)
        assert name == "vulnflow-loaded"
        return [{"uuid": f"comp-{project_uuid}", "name": name}] if project_uuid in self.props else []

    def component_properties_or_none(self, uuid: str) -> list[dict[str, Any]] | None:
        return [
            {"groupName": "vulnflow", "propertyName": n.split(":", 1)[1], "propertyValue": v}
            for n, v in self.props[uuid.removeprefix("comp-")]
        ]


XML = "pkg:deb/debian/libxml2@2.9.14%2Bdfsg-1.3"


def AGENTS(name: str, version: str) -> bool:  # trusts every project, as machines.agent_project would
    return True


LOADED_OK = [
    ("vulnflow:loaded:window", "12 2026-11-20 2026-12-08"),
    ("vulnflow:loaded:rule", "2"),
    ("vulnflow:loaded:judged", "40"),
    ("vulnflow:loaded:never:0", f"pkg:apk/alpine/musl-utils@1.2 {XML}"),
]


def test_holdback_never_holds_back_for_not_loaded(inv):
    """Never-loaded is slimming advice only (owner's decision 2026-12-20): samples every 2 h
    miss a library that loads now and then. Every finding is forwarded; the round counts the
    findings on each never-loaded package for the slimming section."""
    from datetime import date

    from vulnflow.clients import DTProject
    from vulnflow.holdback import REASONS, HoldBack
    from vulnflow.ranking import Ranker

    assert "not-loaded" not in REASONS
    ranker = Ranker(inv.rules, kev={"CVE-2026-9": {"cveID": "CVE-2026-9"}}, record=[])
    tracker = _FakeDebTracker({"CVE-2026-2": "end-of-life", "CVE-2026-3": "low"})
    dt = _FakeLoadedDT({"p1": LOADED_OK})
    hb = HoldBack(ranker, tracker=tracker, dt=dt, trusted=AGENTS, today=date(2026, 12, 9))
    musl = "pkg:apk/alpine/musl-utils@1.2"
    findings = [
        _held_finding("CVE-2026-3", "c1"),
        _held_finding("CVE-2026-4", "c2"),
        _held_finding("CVE-2026-2", "c3"),
        _held_finding("CVE-2026-9", "c4"),  # KEV: counted too, removing the package closes it
        _held_finding("CVE-2026-5", "c5", purl=musl + "?arch=x86_64"),
        _held_finding("CVE-2026-6", "c6", purl="pkg:apk/alpine/busybox@1.37?arch=x86_64"),
    ]
    kept, held = hb.split(json.dumps({"findings": findings}).encode(), _held_project(), "sysadm")
    assert len(json.loads(kept)["findings"]) == 6 and held == {} and hb.held == {}
    assert dt.calls == ["p1"]  # once per project and round
    assert hb.images["p1"]["never"] == sorted([XML, musl])
    assert hb.images["p1"]["never_findings"] == {XML: 4, musl: 1}
    assert hb.images["p1"]["team"] == "sysadm" and hb.images["p1"]["samples"] == 12

    # a host project is never looked up
    host = DTProject(uuid="h1", name="host:x", version="debian-13", active=True, tags=[])
    hb.split(json.dumps({"findings": [_held_finding("CVE-2026-3", "c9")]}).encode(), host, "sysadm")
    assert dt.calls == ["p1"]


def test_holdback_not_loaded_only_on_an_agents_project(inv):
    """A CI key can upload a `vulnflow-loaded` component in its own SBOM: outside an
    agent's project it is never read, so it never feeds the slimming advice."""
    from datetime import date

    from vulnflow.holdback import HoldBack
    from vulnflow.ranking import Ranker

    findings = json.dumps({"findings": [_held_finding("CVE-2026-3", "c1")]}).encode()
    for trusted in (None, lambda name, version: False):
        dt = _FakeLoadedDT({"p1": LOADED_OK})
        hb = HoldBack(Ranker(inv.rules, record=[]), tracker=_FakeDebTracker({"CVE-2026-3": "low"}),
                      dt=dt, trusted=trusted, today=date(2026, 12, 9))  # fmt: skip
        assert hb.split(findings, _held_project(), "sysadm")[1] == {}
        assert dt.calls == [] and hb.images == {}


def test_holdback_never_loaded_counts_need_the_window_and_the_rule(inv):
    from datetime import date

    from vulnflow.holdback import HoldBack
    from vulnflow.ranking import Ranker

    musl = "pkg:apk/alpine/musl-utils@1.2"

    def counted(props, today=date(2026, 12, 9)):
        hb = HoldBack(Ranker(inv.rules, record=[]), tracker=_FakeDebTracker({}),
                      dt=_FakeLoadedDT({"p1": props}), trusted=AGENTS, today=today)  # fmt: skip
        findings = [_held_finding("CVE-2026-3", "c1"), _held_finding("CVE-2026-5", "c5", purl=musl)]
        assert hb.split(json.dumps({"findings": findings}).encode(), _held_project(), "dev")[1] == {}
        return hb.images.get("p1", {}).get("never_findings", {})

    assert counted(LOADED_OK) == {XML: 1, musl: 1}
    assert counted(LOADED_OK, today=date(2026, 11, 26)) == {}  # 6 days: too soon
    assert counted([("vulnflow:loaded:window", "2 2026-11-01 2026-12-08"), *LOADED_OK[1:]]) == {}
    assert counted([LOADED_OK[0], ("vulnflow:loaded:unjudged", "healthcheck runs curl")]) == {}
    assert counted([]) == {}  # no window: an agent without the sampler
    # an agent before rule 2 also listed what programs run on demand could load
    old = [p for p in LOADED_OK if p[0] != "vulnflow:loaded:rule"]
    assert counted(old) == {}
    assert counted([*old, ("vulnflow:loaded:rule", "3")]) == {}


def test_holdback_never_loaded_skips_a_language_package(inv):
    """A Python, npm or Rust package's library loads on import, which an app may do only
    when a request needs it: even listed (an agent can't be trusted to filter), not counted."""
    from datetime import date

    from vulnflow.holdback import HoldBack, Loaded
    from vulnflow.ranking import Ranker

    orjson = "pkg:pypi/orjson@3.13.0"
    props = [*LOADED_OK[:3], ("vulnflow:loaded:never:0", orjson)]
    hb = HoldBack(Ranker(inv.rules, record=[]), tracker=_FakeDebTracker({}),
                  dt=_FakeLoadedDT({"p1": props}), trusted=AGENTS, today=date(2026, 12, 9))  # fmt: skip
    findings = [_held_finding("GHSA-x", "c1", purl=orjson)]
    assert hb.split(json.dumps({"findings": findings}).encode(), _held_project(), "dev")[1] == {}
    assert "never_findings" not in hb.images["p1"]
    loaded = Loaded(12, "2026-11-20", "2026-12-08", 40, frozenset([orjson]))
    assert not loaded.not_loaded(orjson, date(2026, 12, 9))


def test_held_record_keeps_images_of_failed_projects(tmp_path):
    from datetime import date

    from vulnflow.holdback import Held, HeldRecord, write

    path = tmp_path / "held-back.json"
    img = {"project": "container:a", "version": "1+h", "team": "dev", "samples": 5,
           "first": "2026-11-01", "last": "2026-12-08", "judged": 3, "never": [XML],
           "unjudged": ""}  # fmt: skip
    held = {"c1|CVE-1": Held("p1", "container:a", "dev", "debian-unimportant", "p1:c1:v")}
    write(path, held, set(), today=date(2026, 12, 8), images={"p1": img, "p2": {**img, "team": "ops"}})
    rec = HeldRecord.load(path)
    assert rec.images["p1"] == img and rec.entries["c1|CVE-1"]["reason"] == "debian-unimportant"
    write(path, {}, {"p2"}, today=date(2026, 12, 9), images={})
    assert sorted(HeldRecord.load(path).images) == ["p2"]


def test_report_slimming_section():
    from datetime import date

    from vulnflow.report import slimming_section

    base = {"samples": 9, "first": "2026-11-20", "last": "2026-12-08", "unjudged": ""}
    images = {
        "p1": {**base, "project": "container:app", "version": "1+h1", "team": "dev",
               "judged": 30, "never": [XML, "pkg:deb/debian/libcurl4@8"],
               "never_findings": {XML: 3}},
        "p2": {**base, "project": "container:db", "version": "17+h1", "team": "dev",
               "judged": 12, "never": []},
        "p3": {**base, "project": "container:web", "version": "2+h1", "team": "dev",
               "judged": 0, "never": [], "unjudged": "healthcheck runs curl"},
        "p4": {**base, "project": "container:new", "version": "1+h2", "team": "ops",
               "judged": 5, "never": [XML], "first": "2026-12-07"},
    }  # fmt: skip
    s = slimming_section(images, date(2026, 12, 9))
    assert s.text().splitlines() == [
        "2 image(s) judged: 2 package(s) never loaded, 3 finding(s) on them. "
        "Not judged: 1 (a healthcheck that runs another program, or rootless podman); "
        "still sampling: 1.",
    ]
    assert not s.notable  # a list to work through, not a reason to send a quiet daily


def _slim_images():
    base = {"samples": 9, "first": "2026-11-20", "last": "2026-12-08", "unjudged": ""}
    curl, gdbm = "pkg:deb/debian/libcurl4@8", "pkg:deb/debian/libgdbm6@1.24"
    images = {
        "p1": {**base, "project": "container:app", "version": "1+h1", "team": "dev",
               "judged": 30, "never": [XML, curl, gdbm], "never_findings": {XML: 3, curl: 1}},
        "p2": {**base, "project": "container:db", "version": "17+h1", "team": "ops",
               "judged": 12, "never": [gdbm]},
        "p3": {**base, "project": "container:web", "version": "2+h1", "team": "dev",
               "judged": 0, "never": [], "unjudged": "healthcheck runs curl"},
        "p4": {**base, "project": "container:new", "version": "1+h2", "team": "ops",
               "judged": 5, "never": [XML], "first": "2026-12-07"},
    }  # fmt: skip
    return images


def test_slimming_lists_images_by_findings_removed_and_per_team():
    """#225: the "remove from image" fix of `vulnflow fixes` and /fixes."""
    from datetime import date

    from vulnflow.holdback import slim_lines, slimming

    images = _slim_images()
    slim = slimming(images, date(2026, 12, 9))
    assert [i.label for i in slim.images] == ["container:app@1+h1", "container:db@17+h1"]
    app = slim.images[0]
    assert app.packages == [(XML, 3), ("pkg:deb/debian/libcurl4@8", 1)] and app.quiet == ["libgdbm6"]
    assert (slim.judged, slim.unjudged, slim.sampling, slim.findings, slim.never) == (2, 1, 1, 4, 4)
    assert app.to_json() == {
        "project_uuid": "p1", "image": "container:app@1+h1", "team": "dev", "judged": 30,
        "never": 3, "findings": 4,
        "packages": [["libxml2", XML, 3], ["libcurl4", "pkg:deb/debian/libcurl4@8", 1]],
        "quiet": ["libgdbm6"],
    }  # fmt: skip
    ops = slim.for_team("ops")
    assert [i.label for i in ops.images] == ["container:db@17+h1"]
    assert (ops.judged, ops.unjudged, ops.sampling) == (1, 0, 1)
    assert slim.for_team("") is slim
    assert slim_lines(slim.for_team("dev")) == [
        "Slim an image (1): packages the containers never loaded in 7+ days; removing them "
        "closes their findings for real",
        "         4 finding(s)  remove     container:app@1+h1 (team dev)",
        f"              libxml2: 3 finding(s)  {XML}",
        "              libcurl4: 1 finding(s)  pkg:deb/debian/libcurl4@8",
        "              no findings, never loaded: libgdbm6",
        "              3 of 30 packages with a shared library never loaded",
        "  not judged: 1 image(s) (a healthcheck that runs another program, or rootless podman); "
        "still sampling: 0",
    ]
    assert slim_lines(slimming({}, date(2026, 12, 9))) == []


def test_fixes_file_carries_the_slimming():
    from datetime import UTC, date, datetime

    from vulnflow import fixfile
    from vulnflow.fixes import Fixes
    from vulnflow.holdback import slimming

    images = _slim_images()
    at = datetime(2026, 12, 9, 10, 0, tzinfo=UTC)
    doc = fixfile.snapshot(Fixes([], {}, []), lambda r: False, at, None, None,
                           slimming(images, date(2026, 12, 9)))  # fmt: skip
    assert [i["image"] for i in doc["slimming"]["images"]] == [
        "container:app@1+h1",
        "container:db@17+h1",
    ]
    assert doc["slimming"]["counts"] == {
        "dev": {"judged": 1, "unjudged": 1, "sampling": 0},
        "ops": {"judged": 1, "unjudged": 0, "sampling": 1},
    }
    assert fixfile.snapshot(Fixes([], {}, []), lambda r: False, at, None)["slimming"] == {
        "images": [],
        "counts": {},
    }


def test_duplicates_never_copies_an_sbom_property_decision():
    """Security audit 2026-12-08, finding 4: go-reach's closure of GO-x is not copied to the
    CVE alias (go-reach matches aliases itself, and a copy would be outside its ledger)."""
    from vulnflow.duplicates import DuplicatesReport, _copy_decision

    def f(vid):
        return {"component": {"uuid": "c1"}, "vulnerability": {"uuid": f"V-{vid}", "vulnId": vid},
                "analysis": {}}  # fmt: skip

    fake = FakePortfolio([], {"p1": [f("GO-2020-0015"), f("CVE-2020-1")]})
    fake.analyses[("p1", "c1", "V-GO-2020-0015")] = {
        "analysisState": "NOT_AFFECTED",
        "analysisJustification": "CODE_NOT_PRESENT",
        "isSuppressed": True,
        "analysisComments": [
            {"comment": "govulncheck v1.10.0 db 2026-11-24: GO-2020-0015 no vulnerable package of "
                        "x is in the binary; automatic, dt2dojo; reviewed 2026-12-02 via vulnflow"}
        ],
    }  # fmt: skip
    rep = DuplicatesReport()
    dt = DependencyTrack("http://dt", "k", transport=fake)
    group = [f("GO-2020-0015"), f("CVE-2020-1")]
    _copy_decision(
        dt, "p1", "dev/app", "x", "GO-2020-0015 CVE-2020-1", group, group[:1], rep, apply=True
    )
    assert rep.copied == []
    assert rep.left_alone == ["dev/app: x GO-2020-0015 CVE-2020-1 (rests on an SBOM property)"]
    assert ("p1", "c1", "V-CVE-2020-1") not in fake.analyses


def test_agent_container_go_check_holds_for_every_container_of_the_image(tmp_path, monkeypatch):
    """Security audit 2026-12-08, finding 2: the verdict goes on the image's project, so it
    must hold for every container that runs the image; their writable layers can differ."""
    agent = load_agent()
    text = "golang.org/x/text"
    gvc = tmp_path / "govulncheck"
    gvc.write_text("#!/bin/sh\n")
    gvc.chmod(0o755)
    same = [(text, "v0.3.0")]
    docs = [
        {"components": [_go_comp(text, "v0.3.0", "/app/one")]},
        {"components": [_go_comp("golang.org/x/net", "v0.1.0", "/app/two")]},
        {"components": [_go_comp("golang.org/x/sys", "v0.1.0", "/app/three")]},
    ]
    sbom = agent.merge_boms(docs)
    diffs = {  # c1 left the image alone; c2 chowned one, c3 chowned it too and added one
        "c1": "",
        "c2": "C /app/one\nC /app/two\n",
        "c3": "C /app/two\nA /app/three\n",
    }
    copied: list[tuple[str, str]] = []

    def fake_run(argv, timeout=0, stdout_file=None, **kw):
        if argv[1] == "diff":
            return 0, diffs[argv[2]], ""
        if argv[1] == "cp":
            cid, path = argv[-2].split(":", 1)
            copied.append((cid, path))
            stdout_file.write(_tar_of({"bin": path.encode()}))
            return 0, "", ""
        mods = [{"path": m, "version": v} for m, v in same]
        sb = json.dumps({"SBOM": {"go_version": "go1.26.11", "modules": mods}})
        return 0, sb + "\n" + _govulncheck_out([("GO-2022-1059", text, f"{text}/language", "")]), ""

    monkeypatch.setattr(agent, "run", fake_run)
    monkeypatch.setattr(agent, "which", lambda tool: f"/usr/bin/{tool}")
    monkeypatch.setattr(agent, "govulndb", lambda cache, now: tmp_path / "db")
    monkeypatch.setattr(agent, "ARCHIVE_DIR", str(tmp_path))
    cfg = {"govulncheck": str(gvc)}
    notes = agent.container_go_check(cfg, "docker", ["c1", "c2", "c3"], docs, sbom)
    assert copied == [("c2", "/app/one")]  # from the container that changed it, and verified
    assert sorted(notes[1:]) == [
        "govulncheck /app/three: added in the running container, not the image's binary",
        "govulncheck /app/two: changed in 2 running containers",
    ]
    assert notes[0] == "govulncheck: 1 Go module(s) checked in 1 binary(ies)"


def test_receiver_limits_connection_admission(monkeypatch):
    """Security audit 2026-12-08, finding 6 (test from #255): over the cap a connection is
    closed before a thread starts; a finished one frees its slot."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from socket import socket

    from vulnflow import receiver

    monkeypatch.setattr(receiver, "MAX_CONNECTIONS", 1)
    admitted, closed = [], []
    monkeypatch.setattr(
        ThreadingHTTPServer, "process_request", lambda _srv, req, _addr: admitted.append(req)
    )
    monkeypatch.setattr(ThreadingHTTPServer, "process_request_thread", lambda _srv, _req, _addr: None)
    monkeypatch.setattr(ThreadingHTTPServer, "shutdown_request", lambda _srv, req: closed.append(req))
    with (
        receiver.ReceiverServer(("127.0.0.1", 0), BaseHTTPRequestHandler) as server,
        socket() as first,
        socket() as second,
    ):
        address = ("127.0.0.1", 1)
        server.process_request(first, address)
        server.process_request(second, address)
        assert admitted == [first] and closed == [second]
        server.process_request_thread(first, address)
        server.process_request(second, address)
        assert admitted == [first, second]
        server.process_request_thread(second, address)


# ---- post-quantum readiness (#226) ---------------------------------------------------------


def test_pqc_parses_versions_and_matches_only_the_libraries():
    from vulnflow.pqc import at_least, library_of, parse_version

    assert parse_version("1:10.0p1-7") == (10, 0)
    assert parse_version("3.0.17-1~deb12u2") == (3, 0, 17)
    assert parse_version("go1.24.4") == (1, 24, 4)
    assert parse_version("1.1.1w") == (1, 1, 1)
    assert parse_version("9.9_p2-r0") == (9, 9)
    assert parse_version("") is None and parse_version("unknown") is None
    assert at_least((3, 5), (3, 5)) and at_least((3, 5, 0), (3, 5)) and at_least((3, 5), (3, 5, 0))
    assert not at_least((3, 4, 9), (3, 5)) and at_least((10, 0), (9, 0))

    def lib(name, purl):
        found = library_of({"name": name, "purl": purl})
        return found.key if found else None

    deb = "pkg:deb/debian/{}@3.5.1-1?arch=amd64&distro=debian-13"
    assert lib("libssl3t64", deb.format("libssl3t64") + "&upstream=openssl") == "openssl"
    # a package of OpenSSL's source package that isn't in the name list
    assert lib("openssl-provider-legacy", deb.format("x") + "&upstream=openssl%403.5.1-1") == "openssl"
    assert lib("libcrypto3", "pkg:apk/alpine/libcrypto3@3.5.1-r0?upstream=openssl") == "openssl"
    assert lib("openssl@3", "pkg:generic/openssl%403@3.5.1") == "openssl"  # Homebrew (agent)
    assert lib("openssh-server", "pkg:deb/debian/openssh-server@1:10.0p1-7") == "openssh"
    assert lib("stdlib", "pkg:golang/stdlib@1.24.4") == "go"
    # bindings and look-alikes are not the library
    assert lib("openssl", "pkg:cargo/openssl@0.10.73") is None
    assert lib("pyopenssl", "pkg:pypi/pyopenssl@25.1.0") is None
    assert lib("stdlib", "pkg:pypi/stdlib@1.0") is None
    assert lib("libssl-dev", "pkg:deb/debian/libssl-dev@3.5.1-1") is None  # no upstream= given
    assert lib("curl", "pkg:deb/debian/curl@8.14.1-2") is None


def test_pqc_oldest_copy_decides_per_project():
    from vulnflow.pqc import project_libraries, summary, text_lines

    comps = [
        {"name": "stdlib", "version": "go1.24.4", "purl": "pkg:golang/stdlib@1.24.4"},
        {"name": "stdlib", "version": "go1.23.3", "purl": "pkg:golang/stdlib@1.23.3"},
        {"name": "stdlib", "version": "(devel)", "purl": "pkg:golang/stdlib@(devel)"},
        {"name": "openssl", "version": "3.5.1-1", "purl": "pkg:deb/debian/openssl@3.5.1-1"},
        {"name": "openssh-client", "version": "", "purl": "pkg:deb/debian/openssh-client@"},
    ]
    rows = project_libraries("dev", "container:app", "1+h1", comps)
    by = {r.library: r for r in rows}
    assert by["go"].version == "go1.23.3" and by["go"].ready is False and by["go"].copies == 3
    assert by["openssl"].ready is True and by["openssl"].copies == 1
    assert by["openssh"].ready is None  # no readable version
    assert summary(rows) == [
        ("dev", "go", 0, 1, 0),
        ("dev", "openssh", 0, 0, 1),
        ("dev", "openssl", 1, 0, 0),
    ]
    out = text_lines(rows)
    assert "  dev            container:app@1+h1  go go1.23.3 (3 copies)  needs 1.24" in out
    assert "  dev            container:app@1+h1  openssh   unknown" in out
    assert not any("openssl 3.5.1-1" in x for x in out)  # ready: only with everything
    assert any("openssl 3.5.1-1  ready" in x for x in text_lines(rows, everything=True))
    assert text_lines([])[-1] == "No crypto library found in the teams' active projects."


def test_pqc_report_section_lists_projects_not_yet_ready():
    from vulnflow.pqc import Seen
    from vulnflow.report import pqc_section

    seen = [
        Seen("sysadm", "host:web01", "debian-12", "openssh", "1:9.2p1-2+deb12u6", True, 2),
        Seen("sysadm", "host:web01", "debian-12", "openssl", "3.0.17-1~deb12u2", False, 3),
        Seen("dev", "container:app", "", "go", "go1.23.3", False, 1),
    ]
    s = pqc_section(seen)
    text = s.text()
    assert not s.notable and not s.error
    assert "**1** of 3 library copies (one per project) are ready." in text
    assert "OpenSSL 3.5; OpenSSH 9.0; Go (stdlib in binaries) 1.24" in text
    assert "`host:web01@debian-12`" in text and "`3.0.17-1~deb12u2`" in text
    assert "`container:app`" in text and "`go1.23.3`" in text
    assert "9.2p1" not in text  # ready ones are only counted
    assert "No crypto library" in pqc_section([]).text()


def test_pqc_command_reads_components_of_active_projects(tmp_path, monkeypatch, capsys):
    from vulnflow.__main__ import main

    monkeypatch.setenv("DT_URL", "http://dt.test")
    monkeypatch.setenv("DT_API_KEY", secrets.token_hex(8))
    env_file = tmp_path / ".env"
    env_file.write_text("")
    tags = [{"name": "team-sysadm"}, {"name": "kind-host"}]
    fake = FakePortfolio(
        [
            {"uuid": "h1", "name": "host:second", "version": "debian-13", "active": True, "tags": tags},
            {"uuid": "h0", "name": "host:gone", "version": "debian-12", "active": False, "tags": tags},
        ],
        {},
    )
    fake.components["h1"] = [
        {
            "name": "openssh-server",
            "version": "1:10.0p1-7",
            "purl": "pkg:deb/debian/openssh-server@1:10.0p1-7",
        },
        {"name": "stdlib", "version": "go1.22.1", "purl": "pkg:golang/stdlib@1.22.1"},
    ]
    monkeypatch.setattr("vulnflow.net.urllib_transport", fake)
    args = ["--env-file", str(env_file), "--inventory", str(INV), "--data-dir", str(tmp_path)]
    assert main([*args, "pqc", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    rows = out["libraries"]
    assert out["hosts"] == []  # no machines.toml: no agent project to trust
    assert out["code"] == [] and out["devices"] == []
    assert [(r["library"], r["ready"]) for r in rows] == [("go", False), ("openssh", True)]
    assert {r["project"] for r in rows} == {"host:second"}
    assert ("GET", "api/v1/component/project/h1") in fake.calls
    assert not any(c[1].endswith("/h0") for c in fake.calls)  # inactive: not read
    assert main([*args, "pqc", "--team", "nosuch"]) == 2


def test_pqc_report_in_full_compares_with_the_last_one(tmp_path, monkeypatch, capsys):
    import vulnflow.__main__ as vf

    tags = [{"name": "team-sysadm"}, {"name": "kind-host"}]
    fake = FakePortfolio(
        [{"uuid": "h1", "name": "host:second", "version": "debian-12", "active": True, "tags": tags}],
        {},
    )
    old_ssl = {
        "name": "libssl3",
        "version": "3.0.17-1~deb12u2",
        "purl": "pkg:deb/debian/libssl3@3.0.17-1~deb12u2",
    }
    fake.components["h1"] = [
        old_ssl,
        {
            "name": "openssh-server",
            "version": "1:9.2p1-2",
            "purl": "pkg:deb/debian/openssh-server@1:9.2p1-2",
        },
        {"name": "stdlib", "version": "", "purl": "pkg:golang/stdlib@"},
    ]
    monkeypatch.setattr(
        vf, "DependencyTrack", lambda url, key: DependencyTrack(url, key, transport=fake)
    )
    env_file = tmp_path / ".env"
    env_file.write_text(f"DT_API_KEY={secrets.token_hex(8)}\nDT_URL=http://dt\n")
    args = [
        "--env-file",
        str(env_file),
        "--inventory",
        str(INV),
        "--data-dir",
        str(tmp_path / "data"),
        "report",
        "pqc",
    ]

    assert vf.main(args) == 0
    out = capsys.readouterr().out
    assert out.startswith("# vulnflow pqc report, ")
    assert "## Post-quantum readiness of crypto libraries" in out and "## Upstream" not in out
    assert "https://go.dev/doc/go1.24" in out  # the rules with their sources
    assert "**1** of 3 library copies (one per project) are ready." in out and "Last report" not in out
    assert "`3.0.17-1~deb12u2`" in out  # not yet ready
    assert "Version not readable from the SBOM" in out  # stdlib without a version
    assert "## Host crypto facts" in out and "No host reports crypto facts yet." in out
    assert "## Crypto in code" in out and "No project reports crypto in its code yet." in out
    assert "## Device crypto" in out and "No device lists its crypto yet." in out
    state = json.loads((tmp_path / "data" / "report-state.json").read_text())
    assert state["pqc"]["ready"] == 1 and state["pqc"]["total"] == 3

    old_ssl.update(version="3.5.1-1", purl="pkg:deb/debian/libssl3@3.5.1-1")
    assert vf.main([*args, "--mime", "--to", "pqc@example.org", "--no-save"]) == 0
    mail = capsys.readouterr().out
    assert "To: pqc@example.org" in mail and "Subject: vulnflow pqc report (" in mail
    import email
    import email.policy

    text = next(
        str(part.get_content())
        for part in email.message_from_string(mail, policy=email.policy.default).walk()
        if part.get_content_type() == "text/plain"
    )
    assert f"Last report ({state['pqc']['date']}): 1 of 3 (+1 ready)." in text
    assert (
        json.loads((tmp_path / "data" / "report-state.json").read_text())["pqc"]["ready"] == 1
    )  # --no-save

    monkeypatch.setattr(fake, "components", None)  # every component list fails
    assert vf.main(args) == 1
    assert "## Post-quantum readiness (ERROR)" in capsys.readouterr().out
    assert json.loads((tmp_path / "data" / "report-state.json").read_text())["pqc"]["ready"] == 1  # kept


def test_report_state_keeps_what_a_concurrent_report_saved(tmp_path, monkeypatch, capsys):
    """Persistent timers start the daily, weekly and pqc reports together after a boot: a
    report saves only its own entries, read again under the lock, not the file it began with."""
    import vulnflow.__main__ as vf
    import vulnflow.pqc as pqc
    from vulnflow import report as rp

    state_file = tmp_path / "data" / "report-state.json"
    rp.save_state(state_file, {"weekly": {"run": 1}, "cadence": {"old": True}})

    def weekly_saves_meanwhile(inv, dt, team=None, cache=None):
        rp.update_state(state_file, {"weekly": {"run": 2}, "cadence": {"new": True}})
        return [], []

    monkeypatch.setattr(pqc, "readiness", weekly_saves_meanwhile)
    monkeypatch.setattr(pqc, "host_crypto", lambda *a, **kw: ([], []))
    monkeypatch.setattr(pqc, "code_crypto", lambda *a, **kw: ([], []))
    env_file = tmp_path / ".env"
    env_file.write_text(f"DT_API_KEY={secrets.token_hex(8)}\nDT_URL=http://dt\n")
    args = ["--env-file", str(env_file), "--inventory", str(INV)]
    assert vf.main([*args, "--data-dir", str(tmp_path / "data"), "report", "pqc"]) == 0
    capsys.readouterr()
    state = json.loads(state_file.read_text())
    assert state["weekly"] == {"run": 2} and state["cadence"] == {"new": True}
    assert state["pqc"]["total"] == 0


def test_vulnflow_sh_mails_the_pqc_report_to_its_owner(tmp_path: Path) -> None:
    import shutil

    root, env = _fake_upgrade_root(tmp_path, PG18)
    (root / ".env").write_text(
        "VULNFLOW_REPORT_TO=soc@example.org\nVULNFLOW_PQC_REPORT_TO=pqc@example.org\n"
    )
    (root / "inventory").symlink_to(ROOT / "inventory")
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("no bash")
    r = subprocess.run(  # noqa: S603 - our script in a scratch root
        [bash, str(root / "vulnflow.sh"), "report", "pqc"],
        capture_output=True, text=True, env=env, timeout=60, check=False,
    )  # fmt: skip
    assert r.returncode == 1  # no DT_API_KEY: an error section, still mailed
    mail = (tmp_path / "mail.txt").read_text()
    assert "To: pqc@example.org" in mail and "soc@example.org" not in mail
    assert "Post-quantum readiness (ERROR)" in mail and "DT_API_KEY not set" in mail
    assert "pqc report mailed to pqc@example.org" in r.stdout + r.stderr


# ---- host crypto facts (#226 step 2) -------------------------------------------------------


def _ssh_pub(kind: str, *fields: bytes) -> str:
    import base64

    def sstr(b: bytes) -> bytes:
        return len(b).to_bytes(4, "big") + b

    blob = sstr(kind.encode()) + b"".join(sstr(f) for f in fields)
    return f"{kind} {base64.b64encode(blob).decode()} root@host\n"


def test_agent_reads_ssh_host_keys_and_sshd_config(tmp_path, monkeypatch):
    import base64
    import hashlib

    agent = load_agent()
    n = (1 << 3071) | 12345  # a 3072-bit modulus
    rsa = _ssh_pub("ssh-rsa", b"\x01\x00\x01", b"\x00" + n.to_bytes(384, "big"))
    ed = _ssh_pub("ssh-ed25519", bytes(32))
    key = agent.ssh_public_key(rsa)
    blob = base64.b64decode(rsa.split()[1])
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    assert key == {"type": "ssh-rsa", "algorithm": "RSA", "size": 3072, "fingerprint": fp}
    assert agent.ssh_public_key(ed)["algorithm"] == "Ed25519"
    assert agent.ssh_public_key("ssh-rsa AAAA") is None  # truncated
    assert agent.ssh_public_key(ed.replace("ssh-ed25519", "ssh-rsa", 1)) is None  # type mismatch
    assert agent.ssh_public_key("not a key") is None

    ssh = tmp_path / "ssh"
    (ssh / "sshd_config.d").mkdir(parents=True)
    (ssh / "ssh_host_rsa_key.pub").write_text(rsa)
    (ssh / "ssh_host_ed25519_key.pub").write_text(ed)
    (ssh / "ssh_host_ed25519_key").write_text("PRIVATE, never read")
    (ssh / "sshd_config").write_text(
        "# KexAlgorithms commented\nInclude sshd_config.d/*.conf\n"
        "KexAlgorithms curve25519-sha256\nMACs=hmac-sha2-256\nMatch User x\n  Ciphers aes128-ctr\n"
    )
    (ssh / "sshd_config.d" / "10-pq.conf").write_text("kexalgorithms ^mlkem768x25519-sha256\n")
    found: dict = {}
    assert agent.sshd_config(ssh / "sshd_config", found, [], ssh)
    # the Include comes first and wins; Match blocks don't count
    assert found == {"kexalgorithms": "^mlkem768x25519-sha256", "macs": "hmac-sha2-256"}

    monkeypatch.setattr(agent, "SSHD_PATHS", ())
    monkeypatch.setattr(agent, "which", lambda tool: None)
    comps, notes = agent.ssh_facts(ssh)
    assert notes == []
    names = sorted(c["name"] for c in comps)
    assert names == ["ssh-host-key:ssh-ed25519", "ssh-host-key:ssh-rsa", "ssh-server"]
    assert all(c["type"] == "cryptographic-asset" for c in comps)
    server = next(c for c in comps if c["name"] == "ssh-server")
    props = {p["name"]: p["value"] for p in server["properties"]}
    assert props["vulnflow:crypto:source"] == "sshd_config"
    assert props["vulnflow:crypto:kexalgorithms"] == "^mlkem768x25519-sha256"
    assert props["vulnflow:crypto:ciphers"] == "default"
    assert server["cryptoProperties"]["protocolProperties"] == {"type": "ssh", "version": "2"}
    rsa_comp = next(c for c in comps if c["name"] == "ssh-host-key:ssh-rsa")
    assert rsa_comp["version"] == fp  # unique per key: DT merges by name and version
    assert rsa_comp["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"] == 3072
    assert agent.ssh_facts(tmp_path / "nossh") == ([], [])


OPENSSL_X509_TEXT = """Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            1a:2b
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C = US, O = Let's Encrypt, CN = E5
        Validity
            Not Before: Dec  1 08:00:00 2026 GMT
            Not After : Mar  1 07:59:59 2027 GMT
        Subject: CN = www.example.org
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                pub:
                    04:aa
                ASN1 OID: prime256v1
                NIST CURVE: P-256
    Signature Algorithm: ecdsa-with-SHA256
"""


def test_agent_parses_certificates_and_skips_private_keys(tmp_path, monkeypatch):
    import base64

    agent = load_agent()
    info = agent.parse_x509_text(OPENSSL_X509_TEXT)
    assert info == {
        "subject": "CN = www.example.org",
        "cn": "www.example.org",
        "issuer": "C = US, O = Let's Encrypt, CN = E5",
        "not_before": "2026-12-01T08:00:00Z",
        "not_after": "2027-03-01T07:59:59Z",
        "signature": "ecdsa-with-SHA256",
        "algorithm": "EC",
        "size": 256,
        "curve": "P-256",
    }
    libre = "Subject: CN=host.test\nPublic Key Algorithm: rsaEncryption\n    Public-Key: (2048 bit)\n"
    assert agent.parse_x509_text(libre)["cn"] == "host.test"
    assert agent.parse_x509_text(libre)["algorithm"] == "RSA"

    der = b"\x30\x82\x01\x00" + bytes(range(64))
    pem = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"
    assert agent.cert_der(pem) == der and agent.cert_der(der) == der
    private = b"-----BEGIN " + b"PRIVATE KEY-----\nx\n"  # split: the secret-scanning hook
    assert agent.cert_der(pem + private) is None
    assert agent.cert_der(b"hello") is None

    certs = tmp_path / "certs"
    (certs / "live" / "a").mkdir(parents=True)
    (certs / "live" / "a" / "fullchain.pem").write_bytes(pem)
    (certs / "copy.crt").write_bytes(pem)  # the same certificate: one component, two places
    (certs / "privkey.pem").write_bytes(b"never opened: the name says key")
    (certs / "combined.pem").write_bytes(pem + b"-----BEGIN EC " + private[11:])
    (certs / "notes.txt").write_bytes(pem)  # not a certificate suffix
    ran: list = []

    def fake_run(argv, timeout=0, **kw):
        ran.append(kw["input"])
        return 0, OPENSSL_X509_TEXT, ""

    opened: list = []
    real_read = Path.read_bytes

    def read_bytes(self):
        opened.append(self.name)
        return real_read(self)

    monkeypatch.setattr(agent, "which", lambda tool: "/usr/bin/openssl")
    monkeypatch.setattr(agent, "run", fake_run)
    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    comps, notes = agent.cert_facts([str(certs), str(tmp_path / "missing")])
    assert "privkey.pem" not in opened and "notes.txt" not in opened
    assert len(ran) == 1 and b"PRIVATE" not in ran[0]  # only the certificate goes to openssl
    assert len(comps) == 1
    c = comps[0]
    assert c["name"] == "x509:www.example.org" and c["version"].startswith("sha256:")
    assert c["cryptoProperties"]["certificateProperties"]["notValidAfter"] == "2027-03-01T07:59:59Z"
    props = {p["name"]: p["value"] for p in c["properties"]}
    assert props["vulnflow:crypto:algorithm"] == "EC" and props["vulnflow:crypto:curve"] == "P-256"
    assert props["vulnflow:crypto:location"] == f"{certs}/copy.crt, {certs}/live/a/fullchain.pem"
    assert "certificates: 1 file(s) with a private key skipped" in notes
    assert any("missing: not a directory" in x for x in notes)
    assert agent.cert_facts([]) == ([], [])


def test_agent_adds_crypto_to_the_host_sbom_only_when_configured(tmp_path, monkeypatch):
    agent = load_agent()
    comp = {"type": "cryptographic-asset", "name": "ssh-server", "properties": [
        {"name": "vulnflow:crypto:source", "value": "sshd -T"}]}  # fmt: skip
    monkeypatch.setattr(agent, "ssh_facts", lambda: ([comp], []))
    monkeypatch.setattr(agent, "ssh_client_facts", lambda: ([], []))
    monkeypatch.setattr(agent, "cert_facts", lambda dirs: ([], [f"{d}: nope" for d in dirs]))
    sbom = {"specVersion": "1.5", "components": []}
    notes = agent.add_crypto(sbom, {"cert_dirs": ["/etc/a"]})
    assert sbom["specVersion"] == "1.6" and sbom["components"] == [comp]
    assert notes == [
        "crypto: 0 SSH host key(s), sshd settings from sshd -T, without SSH client settings, "
        "0 certificate(s)",
        "crypto: /etc/a: nope",
    ]

    def boom():
        raise agent.ScanError("sshd hung")

    monkeypatch.setattr(agent, "ssh_facts", boom)
    sbom = {"specVersion": "1.6", "components": []}
    assert "crypto: sshd hung" in agent.add_crypto(sbom, {})  # a note, never a failed upload

    monkeypatch.setattr(agent, "HOST_SCANS", {"system": lambda cfg: [{"components": []}]})
    monkeypatch.setattr(agent, "add_carriers", lambda sbom: 0)
    called: list = []

    def record(sbom, spec):
        called.append(spec)
        return []

    monkeypatch.setattr(agent, "add_crypto", record)
    cfg = {"host_project": {"name": "host:a", "version": "1", "tags": [], "scans": ["system"]}}
    agent.collect_host(cfg)
    assert called == []
    agent.collect_host({**cfg, "crypto": {"cert_dirs": []}})
    assert called == [{"cert_dirs": []}]

    f = tmp_path / "config.json"
    base = {"vulnflow_agent_config": 1, "dt_url": "https://dt", "host_project": None}
    f.write_text(json.dumps({**base, "crypto": {"cert_dirs": ["etc/ssl"]}}))
    with pytest.raises(SystemExit, match="absolute paths"):
        agent.load_config(f)
    f.write_text(json.dumps({**base, "crypto": {"cert_dirs": ["/etc/ssl"]}}))
    assert agent.load_config(f)["crypto"] == {"cert_dirs": ["/etc/ssl"]}


def test_machines_crypto_option_reaches_the_host_agent_only(tmp_path):
    from vulnflow.machines import agent_config, agent_root_config

    text = MACHINES_TOML.replace(
        'version = "pinned-1"', 'version = "pinned-1"\ncrypto = true\ncert_dirs = ["/etc/nginx/tls"]'
    )
    inv, m = load_estate(tmp_path, text)
    url = "https://vf.tail1.ts.net:8180"
    assert agent_config(m.hosts["db1"], m, inv, url)["crypto"] == {
        "cert_dirs": ["/etc/nginx/tls"],
        "tls_ports": [],
    }
    assert "crypto" not in agent_config(m.hosts["web1"], m, inv, url)  # off by default
    bad = {
        "crypto = 1": "crypto must be true or false",
        'cert_dirs = ["/etc/x"]': "cert_dirs needs crypto = true",
        'crypto = true\ncert_dirs = ["etc/x"]': "cert_dirs must be absolute",
        'crypto = true\ncert_dirs = ["/etc/../root"]': "cert_dirs must be absolute",
        "tls_ports = [443]": "tls_ports needs crypto = true",
        "crypto = true\ntls_ports = [0]": "tls_ports must be a list of port numbers",
        'crypto = true\ntls_ports = ["443"]': "tls_ports must be a list of port numbers",
        "crypto = true\ntls_ports = [true]": "tls_ports must be a list of port numbers",
        f"crypto = true\ntls_ports = {list(range(1, 22))}": "tls_ports: at most 20",
    }
    for setting, msg in bad.items():
        broken = MACHINES_TOML.replace('version = "pinned-1"', f'version = "pinned-1"\n{setting}')
        with pytest.raises(SystemExit, match=msg):
            load_estate(tmp_path, broken)
    laptop = MACHINES_TOML.replace('kind = "macos"', 'kind = "macos"\ncrypto = true')
    inv_l, m_l = load_estate(tmp_path, laptop)  # clients report too
    assert m_l.hosts["mbp"].client and m_l.hosts["mbp"].crypto
    assert agent_config(m_l.hosts["mbp"], m_l, inv_l, url)["crypto"] == {
        "cert_dirs": [],
        "tls_ports": [],
    }
    only_containers = text.replace('scans = ["system"]\nversion', 'scans = ["containers"]\nversion')
    with pytest.raises(SystemExit, match="needs a host scan"):
        load_estate(tmp_path, only_containers)
    root = MACHINES_TOML + '\n[hosts.web1]\ncontainers_as = "root"\ncrypto = true\n'
    inv, m = load_estate(tmp_path, root)
    assert "crypto" not in (agent_root_config(m.hosts["web1"], m, inv, url) or {})


def test_pqc_ssh_key_exchange_rules():
    from vulnflow.pqc import ssh_offers_pq

    assert ssh_offers_pq("default", "10.0p1") is True
    assert ssh_offers_pq("default", "8.9p1") is False
    assert ssh_offers_pq("default", "unknown") is None and ssh_offers_pq("default", "") is None
    assert ssh_offers_pq("curve25519-sha256,diffie-hellman-group16-sha512", "10.0") is False
    assert ssh_offers_pq("mlkem768x25519-sha256,curve25519-sha256", "") is True  # sshd -T list
    assert ssh_offers_pq("sntrup761x25519-sha512@openssh.com", "") is True
    assert ssh_offers_pq("+sntrup761x25519-sha512@openssh.com", "") is True
    assert ssh_offers_pq("^curve25519-sha256", "9.6p1") is True  # the default stays
    assert ssh_offers_pq("-sntrup761x25519-sha512@openssh.com", "9.6p1") is False
    assert ssh_offers_pq("-sntrup*", "10.0p1") is True  # mlkem768x25519 is still offered
    assert ssh_offers_pq("-sntrup*,mlkem*", "10.0p1") is False


def _crypto_component(uuid: str, name: str) -> dict:
    return {"uuid": uuid, "name": name, "classifier": "CRYPTOGRAPHIC_ASSET"}


def _crypto_properties(**values: str) -> list[dict]:
    return [
        {"groupName": "vulnflow", "propertyName": f"crypto:{k.replace('_', '-')}", "propertyValue": v}
        for k, v in values.items()
    ]


def test_pqc_host_crypto_reads_agent_host_projects_only(tmp_path):
    from vulnflow.machines import agent_project
    from vulnflow.pqc import host_crypto, host_lines
    from vulnflow.report import pqc_hosts_section

    inv, m = load_estate(tmp_path)
    tags = [{"name": "team-sysadm"}, {"name": "kind-host"}]
    fake = FakePortfolio(
        [
            {"uuid": "p1", "name": "host:web1", "version": "debian-13", "active": True, "tags": tags},
            {"uuid": "p2", "name": "host:stranger", "version": "1", "active": True, "tags": tags},
            {"uuid": "p3", "name": "host:db1", "version": "pinned-1", "active": True, "tags": tags},
        ],
        {},
        {
            "s1": _crypto_properties(
                kind="ssh-server", source="sshd_config", kexalgorithms="default", openssh="8.9p1"
            ),
            "k1": _crypto_properties(kind="ssh-host-key", algorithm="RSA", size="3072"),
            "sc": _crypto_properties(
                kind="ssh-client", kexalgorithms="curve25519-sha256", openssh="8.9p1"
            ),
            "k2": _crypto_properties(kind="ssh-host-key", algorithm="Ed25519", size="256"),
            "c1": _crypto_properties(
                kind="certificate",
                algorithm="EC",
                curve="P-256",
                not_after="2027-03-01T07:59:59Z",
                fingerprint="sha256:ab",
                location="/etc/nginx/tls/a.pem",
            ),
            "x1": _crypto_properties(kind="ssh-server", kexalgorithms="curve25519-sha256"),
            "s3": _crypto_properties(
                kind="ssh-server",
                source="sshd -T",
                kexalgorithms="mlkem768x25519-sha256",
                openssh="10.0p1",
            ),
        },
    )
    fake.components["p1"] = [
        {"uuid": "o1", "name": "openssh-server", "classifier": "APPLICATION"},
        _crypto_component("s1", "ssh-server"),
        _crypto_component("k1", "ssh-host-key:ssh-rsa"),
        _crypto_component("sc", "ssh-client"),
        _crypto_component("k2", "ssh-host-key:ssh-ed25519"),
        _crypto_component("c1", "x509:www.example.org"),
    ]
    fake.components["p2"] = [_crypto_component("x1", "ssh-server")]
    fake.components["p3"] = [_crypto_component("s3", "ssh-server")]
    dt = DependencyTrack("http://dt", secrets.token_hex(8), transport=fake)
    hosts, errors = host_crypto(inv, dt, agent_project(m))
    assert errors == []
    assert [(h.project, h.ssh_pq) for h in hosts] == [("host:web1", False), ("host:db1", True)]
    assert ("GET", "api/v1/component/x1/property") not in fake.calls  # not an agent's project
    assert ("GET", "api/v1/component/o1/property") not in fake.calls  # not a crypto asset
    web1 = hosts[0]
    assert web1.host_keys == ["Ed25519", "RSA-3072"]
    assert [(c.algorithm, c.size, c.pq) for c in web1.certs] == [("EC", "P-256", False)]
    out = host_lines(hosts)
    assert "    sshd       no PQ key exchange (default, OpenSSH 8.9p1)" in out
    assert "    ssh client no PQ key exchange (curve25519-sha256)" in out
    assert web1.client and web1.client_pq is False and hosts[1].client is False
    assert "    sshd       PQ hybrid offered (mlkem768x25519-sha256, OpenSSH 10.0p1)" in out
    assert any(
        "cert       EC P-256 (classical, expires 2027-03-01)  /etc/nginx/tls/a.pem" in x for x in out
    )
    assert host_lines([])[0].startswith("Host crypto facts: none reported")
    s = pqc_hosts_section(hosts)
    text = s.text()
    assert not s.notable
    assert "**1** of 2 sshd offer a post-quantum hybrid key exchange. **0** of 1 SSH clients do." in text
    assert "1 of 1 certificates have a classical public key" in text
    assert "no PQ key exchange (curve25519-sha256)" in text  # web1's SSH client
    assert "next expiry 2027-03-01" in text
    assert hosts[0].to_json()["certs"][0]["pq"] is False
    assert host_crypto(inv, dt, lambda n, v: False)[0] == []  # without machines.toml


# ---- crypto in code (#226 step 3) ------------------------------------------------------------


def _workflow_merge_script() -> str:
    import textwrap

    text = (ROOT / "deploy" / "forgejo" / "sbom.yml").read_text()
    body = text.split("<<'MERGE'\n", 1)[1].split("\n          MERGE\n", 1)[0]
    return textwrap.dedent(body)


def test_forgejo_workflow_pins_cdxgen_and_keeps_the_key_out_of_its_step():
    text = (ROOT / "deploy" / "forgejo" / "sbom.yml").read_text()
    assert "CDXGEN_VERSION: v13.12.0" in text
    assert "cdxgen-linux-${arch}-slim" in text and "sha256sum --strict -c -" in text
    for digest in (
        "6abd8b665cb73e1b2bcefd5344bd9d8777fc3a67c236313ce53593cf9c488f5a",  # amd64-slim
        "2beacddc60fb66d02e904a34bb604bafa448b5374754226c19569b666628862b",  # arm64-slim
    ):
        assert digest in text
    scan = text.split("- name: Find crypto in the code", 1)[1].split("- name:", 1)[0]
    assert "DT_API_KEY" not in scan and "--no-install-deps" in scan
    assert "--no-include-formulation" in scan
    for token in ("ACTIONS_RUNTIME_TOKEN", "FORGEJO_TOKEN", "GITHUB_TOKEN"):
        assert f"-u {token}" in scan
    assert "if: vars.CBOM == 'true'" in scan and "continue-on-error: true" in scan
    assert '-o "${HOME}/cbom.cdx.json"' in scan  # outside the checkout syft scans


def test_forgejo_workflow_merges_cdxgen_crypto_into_the_sbom(tmp_path):
    import shutil

    node = shutil.which("node")
    if node is None:
        pytest.skip("no node")
    sbom = tmp_path / "sbom.json"
    cbom = tmp_path / "cbom.json"
    lib = {"type": "library", "name": "lib", "version": "1"}
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [lib]}))

    def asset(name, ref, loc, **extra):
        return {"type": "cryptographic-asset", "name": name, "bom-ref": ref, **extra,
                "cryptoProperties": {"assetType": "algorithm", "oid": "2.5.8.1.1"},
                "properties": [{"name": "cdx:crypto:sourceLocation", "value": loc},
                               {"name": "internal:SrcFile", "value": "index.js"}]}  # fmt: skip

    cbom.write_text(json.dumps({"components": [
        asset("rsa", "crypto/algorithm/rsa@2.5.8.1.1-2048", "a.js:1:1"),
        asset("rsa", "crypto/algorithm/rsa@2.5.8.1.1-2048", "b.js:2:2"),
        asset("rsa", "crypto/algorithm/rsa@2.5.8.1.1-4096", "c.js:3:3"),
        asset("sha-256", "no-at-sign", "d.js:4:4"),
        {"type": "library", "name": "jsonwebtoken", "version": "9.0.2"},
        {"type": "cryptographic-asset", "name": "private-key@index.js:2:0",
         "bom-ref": "crypto/related-crypto-material/private-key/js:index.js:2:0",
         "cryptoProperties": {"assetType": "related-crypto-material"}},  # 13.10: not kept
        {"type": "cryptographic-asset", "name": "RSA-2048", "bom-ref": "crypto/algorithm/RSA-2048@1.2",
         "properties": [{"name": "cdx:crypto:pqc:source", "value": "x" * 1500}]},
    ]}))  # fmt: skip
    r = subprocess.run(  # noqa: S603 - node on our own script and files
        [node, "-", str(sbom), str(cbom)], input=_workflow_merge_script(),
        capture_output=True, text=True, timeout=60, check=True,
    )  # fmt: skip
    assert r.stdout.strip() == "added 4 cryptographic asset(s) from cdxgen"
    out = json.loads(sbom.read_text())
    assert out["specVersion"] == "1.6"
    got = {(c["name"], c.get("version")): c for c in out["components"]}
    # one per name and version (DT merges by those), the library from cdxgen not added
    assert sorted(got) == [("RSA-2048", "1.2"), ("lib", "1"), ("rsa", "2.5.8.1.1-2048"),
                           ("rsa", "2.5.8.1.1-4096"), ("sha-256", "2.5.8.1.1")]  # fmt: skip
    assert len(got[("RSA-2048", "1.2")]["properties"][0]["value"]) == 1000  # DT's limit
    rsa = got[("rsa", "2.5.8.1.1-2048")]
    assert rsa["bom-ref"] == "cbom:rsa@2.5.8.1.1-2048"
    assert [p["value"] for p in rsa["properties"]] == ["a.js:1:1", "b.js:2:2"]  # no internal:


def test_pqc_classifies_algorithm_names():
    from vulnflow.pqc import algorithm_class

    for name in ("rsa", "rsaEncryption", "ecdsa-with-SHA256", "ed25519", "ECDH", "dh",
                 "secp256r1", "P-256", "id-ecPublicKey", "x25519", "curve25519-sha256",
                 "ecdh-sha2-nistp256", "ecp384", "XDH", "SM2", "ECMQV", "ECIES-KEM", "BLS12-381",
                 "GOSTR341012", "GOST R 34.10"):  # fmt: skip
        assert algorithm_class(name) == "vulnerable", name
    for name in ("ML-DSA-65", "ml-kem-768", "x25519mlkem768", "SLH-DSA-SHA2-128s",
                 "sntrup761x25519-sha512", "X-Wing", "Classic-McEliece-348864", "NTRU LPrime",
                 "LMS"):  # fmt: skip
        assert algorithm_class(name) == "pq", name
    for name in ("aes256-GCM", "sha-256", "sha256", "hmacWithSHA256", "chacha20-poly1305", "hkdf",
                 "GOST R 34.11", "SM3", "SM4", "RIPEMD-160"):  # fmt: skip
        assert algorithm_class(name) == "other", name


# ---- crypto in dependencies, from opencbom's bulk files (#226) -------------------------------
def opencbom_record(purl, *names, status="ok", left_out=()):
    def comp(name, kind="algorithm", props=()):
        return {"name": name, "cryptoProperties": {"assetType": kind}, "properties": list(props)}

    out = [{"name": "opencbom:left-out", "value": "guess"}]
    comps = [comp(n) for n in names] + [comp(n, props=out) for n in left_out]
    comps.append(comp("private-key@1", kind="related-crypto-material"))
    return {"purl": purl, "status": status, "components": comps}


class FakeOpencbom:
    """opencbom.com's bulk directory; `calls` are the paths asked for."""

    def __init__(self, files):
        import gzip
        import hashlib

        self.files = {
            eco: gzip.compress("".join(json.dumps(r) + "\n" for r in records).encode())
            for eco, records in files.items()
        }
        self.sums = {eco: hashlib.sha256(body).hexdigest() for eco, body in self.files.items()}
        self.calls: list[str] = []

    def __call__(self, method, url, headers, body, timeout):
        assert method == "GET" and body is None
        path = url.removeprefix("https://opencbom.com/bulk/latest/")
        self.calls.append(path)
        if path == "manifest.json":
            files = [{"ecosystem": e, "sha256": s} for e, s in self.sums.items()]
            doc = {"generatedAt": "2026-12-23T00:54:49Z", "files": files}
            return Response(200, json.dumps(doc).encode(), {})
        return Response(200, self.files[path.removesuffix(".jsonl.gz")], {})

    def http(self):
        from vulnflow.net import Http

        return Http("https://opencbom.com/bulk/latest", transport=self, retries=0)


def test_opencbom_package_keys():
    from vulnflow.opencbom import package_key

    assert package_key("pkg:pypi/Zope.Interface@7.0?x=1#sub") == ("pypi", "zope-interface", "7.0")
    assert package_key("pkg:npm/%40noble/curves@1.9.0") == ("npm", "@noble/curves", "1.9.0")
    assert package_key("pkg:npm/@noble/curves@1.9.0") == ("npm", "@noble/curves", "1.9.0")
    assert package_key("pkg:golang/golang.org/x/crypto@v0.62.0") == (
        "go",
        "golang.org/x/crypto",
        "0.62.0",
    )
    assert package_key("pkg:maven/org.x/Y@1") == ("maven", "org.x/Y", "1")
    for other in ("", "pkg:deb/debian/openssl@3", "pkg:npm/%40noble/curves", "pkg:npm/left-pad", "x"):
        assert package_key(other) is None, other


def test_opencbom_index_is_cached_verified_and_survives_a_failed_download(tmp_path):
    import hashlib

    from vulnflow import opencbom

    fake = FakeOpencbom(
        {
            "pypi": [
                opencbom_record("pkg:pypi/authlib@1.9.9", "RSA", "AES-128-CBC", left_out=["DSA"]),
                opencbom_record("pkg:pypi/authlib@1.9.11", "RSA", "ECDH", "<b>RSA</b>"),
                opencbom_record("pkg:pypi/flask@3.1.3", "SHA1"),
                opencbom_record("pkg:pypi/broken@1", "RSA", status="error"),
            ],
            "npm": [opencbom_record("pkg:npm/jose@6.0.0", "RSA")],
        }
    )
    day = 86400.0
    reg = opencbom.load(tmp_path, ["pypi"], fake.http(), now=100 * day)
    assert fake.calls == ["manifest.json", "pypi.jsonl.gz"]  # whole files, only the ones needed
    assert (reg.as_of, reg.problem) == ("2026-12-23", "")
    assert reg.lookup("pypi", "authlib", "1.9.11") == ("1.9.11", ["ECDH", "RSA"])
    assert reg.lookup("pypi", "authlib", "1.9.10") == ("1.9.9", ["RSA"])  # nearest before
    assert reg.lookup("pypi", "authlib", "1.0") == ("1.9.9", ["RSA"])  # else the first after
    assert reg.lookup("pypi", "authlib", "odd") == ("1.9.11", ["ECDH", "RSA"])
    assert reg.lookup("pypi", "flask", "3.1.3") == ("3.1.3", [])  # covered, nothing found
    assert reg.lookup("pypi", "broken", "1") is None and reg.lookup("npm", "jose", "6.0.0") is None

    fake.calls.clear()
    assert opencbom.load(tmp_path, ["pypi"], fake.http(), now=106 * day).packages == reg.packages
    assert fake.calls == []  # younger than a week
    opencbom.load(tmp_path, ["pypi"], fake.http(), now=108 * day)
    assert fake.calls == ["manifest.json"]  # the same sha256: not downloaded again

    fake.sums["pypi"] = "0" * 64  # the file isn't what the manifest says
    old = opencbom.load(tmp_path, ["pypi"], fake.http(), now=120 * day)
    assert old.packages == reg.packages and "sha256 differs" in old.problem
    fake.files["npm"] = b"not gzip"
    fake.sums["npm"] = hashlib.sha256(b"not gzip").hexdigest()
    none = opencbom.load(tmp_path, ["npm"], fake.http(), now=120 * day)
    assert none.packages == {} and none.problem.startswith("could not update npm: ")


def test_opencbom_limits_the_unpacked_size(monkeypatch):
    import gzip

    from vulnflow import opencbom

    monkeypatch.setattr(opencbom, "MAX_LINE", 100)
    with pytest.raises(ValueError, match="larger than expected"):
        opencbom.build_index(gzip.compress(b"x" * 1000), "pypi")
    monkeypatch.setattr(opencbom, "MAX_BYTES", 150)
    with pytest.raises(ValueError, match="larger than expected"):
        opencbom.build_index(gzip.compress((b"{}" + b" " * 60 + b"\n") * 9), "pypi")


def test_pqc_lists_crypto_in_dependencies(tmp_path, monkeypatch, capsys):
    import vulnflow.opencbom as opencbom
    from vulnflow import pqcfile
    from vulnflow.__main__ import main
    from vulnflow.config import Machines
    from vulnflow.report import pqc_dependencies_section

    site = FakeOpencbom(
        {
            "pypi": [
                opencbom_record("pkg:pypi/authlib@1.9.9", "RSA", "RSA-2048", "ML-KEM-768"),
                opencbom_record("pkg:pypi/flask@3.1.3", "SHA1"),
            ]
        }
    )
    real_load = opencbom.load
    monkeypatch.setattr(opencbom, "load", lambda d, e, h, n: real_load(d, e, site.http(), n))
    tags = [{"name": "team-sysadm"}]
    dt = FakePortfolio(
        [
            {"uuid": "a", "name": "app-a", "version": "1", "active": True, "tags": tags},
            {"uuid": "b", "name": "app-b", "version": "2", "active": True, "tags": tags},
        ],
        {},
    )
    authlib = {"name": "authlib", "version": "1.9.11", "purl": "pkg:pypi/authlib@1.9.11"}
    dt.components["a"] = [
        authlib,
        {"name": "flask", "version": "3.1.3", "purl": "pkg:pypi/flask@3.1.3"},
        {"name": "secret", "version": "1", "purl": "pkg:pypi/our-secret-package@1"},
    ]
    dt.components["b"] = [authlib, {"name": "libc6", "version": "2", "purl": "pkg:deb/debian/libc6@2"}]
    monkeypatch.setattr("vulnflow.net.urllib_transport", dt)
    monkeypatch.setenv("DT_URL", "http://dt.test")
    monkeypatch.setenv("DT_API_KEY", secrets.token_hex(8))
    monkeypatch.delenv("VULNFLOW_OPENCBOM", raising=False)
    (tmp_path / ".env").write_text("")
    args = ["--env-file", str(tmp_path / ".env"), "--inventory", str(INV)]
    args += ["--data-dir", str(tmp_path)]
    assert main([*args, "pqc", "--json"]) == 0
    assert "dependencies" not in json.loads(capsys.readouterr().out) and site.calls == []  # off

    monkeypatch.setenv("VULNFLOW_OPENCBOM", "1")
    assert main([*args, "pqc", "--json"]) == 0
    deps = json.loads(capsys.readouterr().out)["dependencies"]
    assert site.calls == ["manifest.json", "pypi.jsonl.gz"]  # no package name leaves
    assert deps["coverage"] == {"sysadm": [3, 2, 1]} and "CC BY 4.0" in deps["source"]
    (row,) = deps["packages"]
    assert (row["package"], row["versions"]) == ("pypi/authlib", [["1.9.11", "1.9.9"]])
    assert row["vulnerable"] == ["RSA", "RSA-2048"] and row["pq"] == ["ML-KEM-768"]
    assert row["projects"] == [["app-a", "1"], ["app-b", "2"]]
    assert main([*args, "pqc"]) == 0
    text = capsys.readouterr().out
    assert "pypi/authlib 1.9.11 (scanned: 1.9.9)" in text
    assert "    quantum-vulnerable  RSA\n" in text  # RSA-2048 beside RSA adds nothing
    assert "sysadm: 2 of 3 language packages are in the data, 1 in this very version" in text
    assert main([*args, "report", "pqc", "--no-save"]) == 0
    assert "## Crypto in dependencies" in capsys.readouterr().out

    inv = load_inventory(INV)
    client = DependencyTrack("http://dt.test", secrets.token_hex(8), transport=dt)
    assert pqcfile.update(inv, client, tmp_path, Machines(), opencbom=True) == (True, [])
    doc = pqcfile.read(tmp_path / pqcfile.FILE)[0]
    assert doc is not None and doc["dependencies"] == deps
    # written just now, so not due; but at once when the dependencies are of another format
    # or missing (the setting is new)
    assert pqcfile.update(inv, client, tmp_path, Machines(), opencbom=True) == (False, [])
    for old in ({**deps, "format": 1}, None):
        (tmp_path / pqcfile.FILE).write_text(json.dumps({**doc, "dependencies": old}))
        assert pqcfile.update(inv, client, tmp_path, Machines()) == (False, [])
        assert pqcfile.update(inv, client, tmp_path, Machines(), opencbom=True) == (True, [])
    # the site being down never fails the file: the problem is shown instead
    down = opencbom.Dependencies(problem="could not update pypi: timed out")
    assert "old or incomplete: could not update pypi" in pqc_dependencies_section(down).text()
    assert not pqc_dependencies_section(down).notable


def test_opencbom_groups_versions_and_lists_packages_without_pq_first(tmp_path, monkeypatch):
    import vulnflow.opencbom as opencbom
    from vulnflow.report import pqc_dependencies_section

    site = FakeOpencbom(
        {
            "cargo": [
                opencbom_record("pkg:cargo/rustls@0.21.0", "X25519"),
                opencbom_record("pkg:cargo/rustls@0.23.0", "X25519", "ML-KEM-768"),
                opencbom_record("pkg:cargo/rsa@0.9.10", "RSA"),
                opencbom_record("pkg:cargo/ring@0.17.8", "ECDSA"),
                opencbom_record("pkg:cargo/edge@1.0.0", "Ed25519"),
            ]
        }
    )
    text = (
        MACHINES_TOML
        + """
[hosts.web1]
exposure = "internet"
[hosts.web1.images]
"proxy" = { exposure = "external-auth" }
"""
    )
    inv, machines = load_estate(tmp_path, text)
    tags = [{"name": "team-dev"}, {"name": "host-web1"}]
    names = ("container:app", "container:job", "container:proxy")
    dt = FakePortfolio(
        [{"uuid": n, "name": n, "version": "1+web1", "active": True, "tags": tags} for n in names], {}
    )

    def crates(*purls):
        return [{"name": p, "version": "", "purl": f"pkg:cargo/{p}"} for p in purls]

    dt.components["container:app"] = crates("rustls@0.21.0", "rsa@0.9.10", "ring@0.17.8")
    dt.components["container:job"] = crates("rustls@0.23.0", "rsa@0.9.9")
    dt.components["container:proxy"] = crates("edge@1.0.0", "rustls@0.23.0")
    client = DependencyTrack("http://dt.test", secrets.token_hex(8), transport=dt)
    deps, errors = opencbom.dependency_crypto(inv, client, tmp_path, machines, http=site.http())
    assert errors == []
    # nothing post-quantum first; there the exposed one, then by the number of projects.
    # The images without an entry stay unknown: a container doesn't get its host's exposure.
    assert [(d.package, d.exposure, len(d.projects)) for d in deps.packages] == [
        ("cargo/edge", "external-auth", 1),
        ("cargo/rsa", "", 2),
        ("cargo/ring", "", 1),
        ("cargo/rustls", "external-auth", 3),
    ]
    rsa, rustls = deps.packages[1], deps.packages[3]
    assert rsa.versions == [("0.9.10", "0.9.10"), ("0.9.9", "0.9.10")]  # newest first
    assert rustls.pq == ["ML-KEM-768"] and rustls.without_pq == ["0.21.0"]
    lines = opencbom.text_lines(deps)
    assert "  cargo/rsa 0.9.10, 0.9.9 (scanned: 0.9.10)" in lines
    assert "    post-quantum        ML-KEM-768 (not in 0.21.0)" in lines
    assert "  4 packages with public-key crypto: 3 with nothing post-quantum, 1 with it" in lines
    assert "ML-KEM-768 (not in 0.21.0)" in pqc_dependencies_section(deps).text()

    monkeypatch.setattr(opencbom, "TEXT_ROWS", 2)
    short = opencbom.text_lines(deps)
    assert "  ... and 2 more; --all lists them" in short and not any("rustls" in x for x in short)
    assert opencbom.text_lines(deps, everything=True) == lines
    many = [(str(n), str(n)) for n in range(5)]
    assert opencbom.versions_label(many) == "0, 1, 2 +2"


def test_pqc_code_crypto_lists_algorithms_of_projects(tmp_path):
    from vulnflow.pqc import code_crypto, code_lines
    from vulnflow.report import pqc_code_section

    inv, _ = load_estate(tmp_path)
    dev = [{"name": "team-dev"}, {"name": "kind-app"}]
    fake = FakePortfolio(
        [
            {"uuid": "a1", "name": "webapp", "version": "v1.2", "active": True, "tags": dev},
            {"uuid": "a2", "name": "pqapp", "version": "v2", "active": True, "tags": dev},
            {"uuid": "a3", "name": "plain", "version": "v1", "active": True, "tags": dev},
            {"uuid": "h1", "name": "host:web1", "version": "1", "active": True, "tags": dev},
        ],
        {},
    )

    def asset(name, version):
        return {
            "uuid": f"u-{name}",
            "name": name,
            "version": version,
            "classifier": "CRYPTOGRAPHIC_ASSET",
        }

    fake.components["a1"] = [
        asset("rsa", "2.5.8.1.1-2048"),
        asset("aes256-GCM", "2.16.840.1.101.3.4.1.46"),
        asset("sha-256", "2.16.840.1.101.3.4.2.1"),
        {"uuid": "l1", "name": "jsonwebtoken", "version": "9.0.2", "classifier": "LIBRARY"},
    ]
    fake.components["a2"] = [asset("ML-KEM-768", "2.16.840.1.101.3.4.4.2")]
    fake.components["a3"] = [{"uuid": "l2", "name": "x", "version": "1", "classifier": "LIBRARY"}]
    fake.components["h1"] = [asset("ssh-server", "10.0p1")]  # host facts, not code
    dt = DependencyTrack("http://dt", secrets.token_hex(8), transport=fake)
    cache: dict = {}
    code, errors = code_crypto(inv, dt, cache=cache)
    assert errors == []
    assert [(c.project, c.of("vulnerable"), c.of("pq")) for c in code] == [
        ("webapp", ["rsa-2048"], []),
        ("pqapp", [], ["ML-KEM-768"]),
    ]
    assert not any("/property" in path for _, path in fake.calls)  # names only
    calls = len(fake.calls)
    code_crypto(inv, dt, cache=cache)
    assert not any(p.startswith("api/v1/component/project/") for _, p in fake.calls[calls:])  # cached
    out = code_lines(code)
    assert (
        "    quantum-vulnerable  rsa-2048" in out
        and "    other               aes256-GCM, sha-256" in out
    )
    assert code_lines([])[0].startswith("Crypto in code: none reported")
    s = pqc_code_section(code)
    assert not s.notable
    text = s.text()
    assert "**1** of 2 projects use quantum-vulnerable algorithms." in text and "`webapp@v1.2`" in text
    assert code[0].to_json()["algorithms"][0] == {
        "name": "aes256-GCM",
        "version": "2.16.840.1.101.3.4.1.46",
        "class": "other",
    }


SSH_G_OUTPUT = """user alice
hostname vulnflow-agent.invalid
port 22
kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
hostkeyalgorithms ssh-ed25519-cert-v01@openssh.com,ssh-ed25519
ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
macs hmac-sha2-256-etm@openssh.com
"""


def test_agent_reports_the_ssh_client_settings_without_connecting(monkeypatch):
    agent = load_agent()
    ran: list = []

    def fake_run(argv, timeout=0, **kw):
        ran.append(argv)
        if argv[1] == "-G":
            return 0, SSH_G_OUTPUT, ""
        return 0, "", "OpenSSH_10.0p2, LibreSSL 3.3.6\n"  # ssh -V on macOS

    monkeypatch.setattr(agent, "which", lambda tool: "/usr/bin/ssh" if tool == "ssh" else None)
    monkeypatch.setattr(agent, "run", fake_run)
    comps, notes = agent.ssh_client_facts()
    assert notes == [] and ran[0] == ["/usr/bin/ssh", "-G", "vulnflow-agent.invalid"]
    assert not any("vulnflow-agent.invalid" in a and "-G" not in a for a in ran)  # never a connect
    c = comps[0]
    assert (c["name"], c["version"], c["type"]) == ("ssh-client", "10.0p2", "cryptographic-asset")
    props = {p["name"].removeprefix("vulnflow:crypto:"): p["value"] for p in c["properties"]}
    assert props["kind"] == "ssh-client" and props["source"] == "ssh -G"
    assert props["kexalgorithms"].startswith("mlkem768x25519-sha256,")
    assert "user" not in props and "hostname" not in props  # only the four settings

    monkeypatch.setattr(agent, "run", lambda argv, timeout=0, **kw: (255, "", "bad config"))
    assert agent.ssh_client_facts() == ([], ["ssh -G failed (255): bad config"])
    monkeypatch.setattr(agent, "which", lambda tool: None)
    assert agent.ssh_client_facts() == ([], [])


def test_device_crypto_column_parses_uploads_and_reports(inv, tmp_path):
    import base64

    from vulnflow.config import load_devices, load_machines
    from vulnflow.devices import device_bom, import_devices
    from vulnflow.pqc import device_crypto, device_lines
    from vulnflow.report import pqc_devices_section

    devs = load_devices(ROOT / "devices.example.csv", inv.teams)
    fw = devs["fw-edge-01"]
    assert fw.crypto == (("tls", "x25519"), ("cert", "rsa-2048"), ("ipsec", "ecp384"))
    assert devs["esx-03"].crypto == ()

    head = "name,team,vendor,product,version,crypto\n"
    f = tmp_path / "d.csv"
    f.write_text(
        head + "fw,network,fortinet,fortios,7.4.3, SSH=mlkem768x25519-sha256 ;;rsa-4096;rsa-4096\n"
    )
    (d,) = load_devices(f, inv.teams).values()
    assert d.crypto == (("ssh", "mlkem768x25519-sha256"), ("", "rsa-4096"))  # lower use, no repeats
    for bad in ("ssh=", "ssh=a b", "1ssh=x25519", ";".join(f"rsa-{i}" for i in range(21)), "a=b=c"):
        f.write_text(head + f"fw,network,fortinet,fortios,7.4.3,{bad}\n")
        with pytest.raises(SystemExit, match="crypto"):
            load_devices(f, inv.teams)
    j = tmp_path / "d.json"
    row = {"name": "fw", "team": "network", "vendor": "fortinet", "product": "fortios", "version": "1"}
    j.write_text(json.dumps([{**row, "crypto": ["tls=x25519", "cert=ML-DSA-65"]}]))
    assert load_devices(j, inv.teams)["fw"].crypto == (("tls", "x25519"), ("cert", "ML-DSA-65"))
    for bad_value in ([1], {"tls": "x25519"}, 3):
        j.write_text(json.dumps([{**row, "crypto": bad_value}]))
        with pytest.raises(SystemExit, match="crypto"):
            load_devices(j, inv.teams)

    bom = json.loads(device_bom(fw))
    assert bom["specVersion"] == "1.6"
    device, *assets = bom["components"]
    assert device["name"] == "fortios" and "properties" not in device
    assert [(a["type"], a["name"], a["version"]) for a in assets] == [
        ("cryptographic-asset", "x25519", "tls"),
        ("cryptographic-asset", "rsa-2048", "cert"),
        ("cryptographic-asset", "ecp384", "ipsec"),
    ]
    props = {p["name"]: p["value"] for p in assets[1]["properties"]}
    assert props == {
        "vulnflow:crypto:kind": "device",
        "vulnflow:crypto:use": "cert",
        "vulnflow:crypto:source": "devices",
    }
    assert json.loads(device_bom(devs["esx-03"]))["specVersion"] == "1.5"  # no column: as before

    # a changed crypto column uploads again the same day
    devices = tmp_path / "devices.csv"
    devices.write_text(
        "name,team,vendor,product,version,crypto\nfw,network,fortinet,fortios,7.4.3,tls=x25519\n"
    )
    machines = load_machines(tmp_path / "none.toml", inv.teams, devices)
    t = FakeTransport({"PUT /api/v1/bom": {"token": "tok"}})
    dt = DependencyTrack("http://dt", secrets.token_hex(8), transport=t)
    state = tmp_path / "device-sboms.json"
    assert len(import_devices(machines, inv, dt, state, now=1000.0).uploaded) == 1
    assert import_devices(machines, inv, dt, state, now=1001.0).unchanged == ["fw"]
    devices.write_text(devices.read_text().replace("tls=x25519", "tls=X25519MLKEM768"))
    machines = load_machines(tmp_path / "none.toml", inv.teams, devices)
    assert len(import_devices(machines, inv, dt, state, now=1002.0).uploaded) == 1
    sent = json.loads(base64.b64decode(json.loads(t.calls[-1][3])["bom"]))
    assert sent["components"][1]["name"] == "X25519MLKEM768"

    rows = device_crypto(devs)
    assert [r.project for r in rows] == ["net:fw-edge-01", "net:sw-core-01"]  # esx-03: no column
    assert rows[0].of("vulnerable") == ["tls=x25519", "cert=rsa-2048", "ipsec=ecp384"]
    assert rows[1].of("vulnerable") == ["ssh=curve25519-sha256", "ssh=ecdh-sha2-nistp256"]
    assert device_crypto(devs, "virt") == []
    lines = device_lines(rows)
    assert "    quantum-vulnerable  tls=x25519, cert=rsa-2048, ipsec=ecp384" in lines
    assert device_lines([])[0].startswith("Device crypto: none listed")
    assert rows[0].to_json()["algorithms"][0] == {"use": "tls", "name": "x25519", "class": "vulnerable"}
    s = pqc_devices_section(rows)
    assert not s.notable
    text = s.text()
    assert "**2** of 2 devices use quantum-vulnerable algorithms; 0 use a post-quantum one." in text
    assert "`net:fw-edge-01@7.4.3`" in text


# ---------------------------------------------------------------------- PQC: TLS, exposure, views
S_CLIENT_30 = """depth=0 CN = localhost
verify error:num=18:self-signed certificate
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN = localhost
Hash used: SHA256
Signature type: ECDSA
Verification error: self-signed certificate
Server Temp Key: X25519, 253 bits
DONE
"""  # OpenSSL 3.0.13, checked against `openssl s_server` on 2026-12-16
S_CLIENT_35 = """Connecting to 127.0.0.1
depth=0 CN=localhost
verify error:num=18:self-signed certificate
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN=localhost
Hash used: SHA256
Signature type: ecdsa_secp256r1_sha256
Verification error: self-signed certificate
Negotiated TLS1.3 group: X25519MLKEM768
DONE
"""  # OpenSSL 3.5.9 (Debian 13), checked against `openssl s_server` on 2026-12-23
HYBRIDS = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"
NO_GROUP = (
    "Call to SSL_CONF_cmd(-groups, X25519MLKEM768:X25519:P-256:P-384) failed\n"
    "4067391FA77F0000:error:0A080106:SSL routines:gid_cb:passed invalid argument:"
    "../ssl/t1_lib.c:750:group 'X25519MLKEM768' cannot be set\n"
)


def test_agent_tls_listeners_are_checked_on_localhost_only(monkeypatch):
    agent = load_agent()
    assert agent.parse_s_client(S_CLIENT_30) == {
        "protocol": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "signature": "ECDSA",
        "group": "X25519",
    }
    assert agent.parse_s_client(S_CLIENT_35)["group"] == "X25519MLKEM768"
    # a NIST curve is named second (3.5 says Peer, 3.0 says Server)
    for line, group, curve in (
        ("Peer Temp Key: ECDH, secp384r1, 384 bits", "secp384r1", "P-384"),
        ("Server Temp Key: ECDH, prime256v1, 256 bits", "prime256v1", "P-256"),
        ("Peer Temp Key: X25519, 253 bits", "X25519", "Curve25519"),
        ("Server Temp Key: DH, 2048 bits", "DH", ""),
    ):
        assert agent.parse_s_client(line) == {"group": group}
        assert agent.cdx_curve(group) == curve

    ran: list = []
    answers = {443: (0, S_CLIENT_35), 8443: (0, S_CLIENT_30), 9443: (1, "connect:errno=111\n")}

    def fake_run(argv, timeout=0, **kw):
        ran.append(argv)
        assert kw.get("input") == b""  # nothing is sent
        port = int(argv[argv.index("-connect") + 1].rsplit(":", 1)[1])
        code, err = answers[port]
        return code, "", err

    monkeypatch.setattr(agent, "which", lambda tool: "/usr/bin/openssl" if tool == "openssl" else None)
    monkeypatch.setattr(agent, "run", fake_run)
    comps, notes = agent.tls_facts([443, 8443, 9443])
    assert all(a[3].startswith("127.0.0.1:") for a in ran)  # never another address
    assert ran[0][-2:] == ["-groups", f"{HYBRIDS}:X25519:P-256:P-384"]
    props = [
        {p["name"].removeprefix("vulnflow:crypto:"): p["value"] for p in c["properties"]} for c in comps
    ]
    assert [(c["name"], c["version"]) for c in comps] == [
        ("tls-server:443", "TLSv1.3"),
        ("tls-server:8443", "TLSv1.3"),
    ]
    assert (props[0]["pq"], props[0]["family"]) == ("yes", "ML-KEM")
    assert (props[1]["pq"], props[1]["group"], props[1]["curve"], props[1]["family"]) == (
        "no",
        "X25519",
        "Curve25519",
        "ECDH",
    )
    assert notes == ["tls: no handshake on 127.0.0.1:9443: connect:errno=111"]

    # a listener kept to the NIST curves negotiates another hybrid: also post-quantum
    answers[443] = (0, S_CLIENT_35.replace("X25519MLKEM768", "SecP256r1MLKEM768"))
    comps, _ = agent.tls_facts([443])
    nist = {p["name"].removeprefix("vulnflow:crypto:"): p["value"] for p in comps[0]["properties"]}
    assert (nist["pq"], nist["group"], nist["family"]) == ("yes", "SecP256r1MLKEM768", "ML-KEM")

    answers[443] = (0, S_CLIENT_30.replace("X25519, 253", "ECDH, secp384r1, 384"))
    comps, _ = agent.tls_facts([443])
    p384 = {p["name"].removeprefix("vulnflow:crypto:"): p["value"] for p in comps[0]["properties"]}
    assert (p384["pq"], p384["curve"], p384["family"]) == ("no", "P-384", "ECDH")

    # an openssl that knows only X25519MLKEM768 offers that one, and its "no" stands
    ran.clear()

    def one_hybrid(argv, timeout=0, **kw):
        ran.append(argv)
        return (1, "", NO_GROUP) if "SecP256r1MLKEM768" in argv[-1] else (0, "", S_CLIENT_30)

    monkeypatch.setattr(agent, "run", one_hybrid)
    comps, notes = agent.tls_facts([443, 8443])
    assert [a[-1] for a in ran] == [
        f"{HYBRIDS}:X25519:P-256:P-384",
        "X25519MLKEM768:X25519:P-256:P-384",
        "X25519MLKEM768:X25519:P-256:P-384",
    ]
    assert notes == [] and "no" in [p["value"] for p in comps[0]["properties"]]

    # an openssl without any hybrid group: retried without them, and the answer is "unknown"
    ran.clear()

    def old_openssl(argv, timeout=0, **kw):
        ran.append(argv)
        if "X25519MLKEM768" in argv[-1]:
            return 1, "", NO_GROUP
        return 0, "", S_CLIENT_30

    monkeypatch.setattr(agent, "run", old_openssl)
    comps, notes = agent.tls_facts([443, 8443])
    assert [a[-1] for a in ran] == [
        f"{HYBRIDS}:X25519:P-256:P-384",
        "X25519MLKEM768:X25519:P-256:P-384",
        "X25519:P-256:P-384",
        "X25519:P-256:P-384",  # not offered again
    ]
    assert [p["value"] for c in comps for p in c["properties"] if p["name"].endswith(":pq")] == [
        "unknown",
        "unknown",
    ]
    assert notes == ["tls: this host's openssl can't offer X25519MLKEM768 (needs OpenSSL 3.5)"]
    assert agent.tls_facts([]) == ([], [])
    monkeypatch.setattr(agent, "which", lambda tool: None)
    assert agent.tls_facts([443]) == ([], ["tls: openssl not found"])


def test_agent_tls_ports_config_and_summary(tmp_path, monkeypatch):
    agent = load_agent()
    base = {"vulnflow_agent_config": agent.CONFIG_FORMAT, "dt_url": "https://dt"}
    for ports in ([443, 8443], []):
        f = tmp_path / "c.json"
        f.write_text(json.dumps({**base, "crypto": {"cert_dirs": [], "tls_ports": ports}}))
        assert agent.load_config(f)["crypto"]["tls_ports"] == ports
    for bad in (["443"], [0], [70000], [True], "443"):
        f.write_text(json.dumps({**base, "crypto": {"cert_dirs": [], "tls_ports": bad}}))
        with pytest.raises(SystemExit, match="tls_ports"):
            agent.load_config(f)
    tls = {"type": "cryptographic-asset", "name": "tls-server:443", "properties": []}
    monkeypatch.setattr(agent, "ssh_facts", lambda: ([], []))
    monkeypatch.setattr(agent, "ssh_client_facts", lambda: ([], []))
    monkeypatch.setattr(agent, "cert_facts", lambda dirs: ([], []))
    monkeypatch.setattr(agent, "tls_facts", lambda ports: ([tls] if ports else [], []))
    sbom = {"specVersion": "1.5", "components": []}
    notes = agent.add_crypto(sbom, {"cert_dirs": [], "tls_ports": [443]})
    assert notes[0].endswith(", 1 TLS listener(s)") and sbom["components"] == [tls]
    assert "TLS" not in agent.add_crypto({"specVersion": "1.6", "components": []}, {})[0]


def test_agent_names_curves_and_families_as_cyclonedx_17():
    agent = load_agent()
    curves = {"prime256v1": "P-256", "secp384r1": "P-384", "P-521": "P-521", "ECDSA-P256": "P-256",
              "ecdsa-sha2-nistp384": "P-384", "X25519": "Curve25519", "Ed448": "Ed448",
              "brainpoolP256r1": "brainpoolP256r1", "RSA": ""}  # fmt: skip
    assert {k: agent.cdx_curve(k) for k in curves} == curves
    families = {"ML-DSA-65": "ML-DSA", "SLH-DSA-SHA2-128s": "SLH-DSA", "X25519MLKEM768": "ML-KEM",
                "Ed25519": "EdDSA", "ECDSA-P256": "ECDSA", "X25519": "ECDH", "RSA-PSS": "RSASSA-PSS",
                "DSA": "DSA", "RSA": "", "EC": "", "P-256": ""}  # fmt: skip
    assert {k: agent.cdx_family(k) for k in families} == families


def _pqc_hosts():
    from vulnflow.pqc import host_facts

    web = host_facts(
        "sysadm",
        "host:web1",
        "13",
        [
            {"kind": "ssh-server", "kexalgorithms": "mlkem768x25519-sha256", "openssh": "10.0p1"},
            {"kind": "tls-server", "port": "8443", "protocol": "TLSv1.3", "group": "X25519", "pq": "no"},
            {
                "kind": "tls-server",
                "port": "443",
                "protocol": "TLSv1.3",
                "group": "X25519MLKEM768",
                "pq": "yes",
            },
            {"kind": "certificate", "algorithm": "EC", "curve": "P-256", "fingerprint": "sha256:a"},
        ],
    )
    db = host_facts(
        "sysadm",
        "host:db1",
        "pinned-1",
        [{"kind": "ssh-server", "kexalgorithms": "curve25519-sha256", "openssh": "9.2p1"}],
    )
    return web, db


def test_pqc_tls_listeners_and_exposure_order(tmp_path, inv):
    from vulnflow.config import load_devices
    from vulnflow.pqc import CodeCrypto, device_crypto, exposure_of, host_lines, weigh
    from vulnflow.report import pqc_hosts_section

    web, db = _pqc_hosts()
    assert [(t.port, t.pq) for t in web.tls] == [("443", "yes"), ("8443", "no")]
    assert web.tls[1].label == "8443 classical (X25519, TLSv1.3)"
    assert web.classical_kex and db.classical_kex  # a classical TLS listener counts
    text = MACHINES_TOML.replace('version = "pinned-1"', 'version = "pinned-1"\nexposure = "internet"')
    text += '\n[hosts.web1]\nexposure = "restricted"\n'
    text += '\n[projects."code:myapp"]\nexposure = "external-auth"\n'
    _, m = load_estate(tmp_path, text)
    m.devices = load_devices(ROOT / "devices.example.csv", inv.teams)
    assert (exposure_of(m, "host:db1"), exposure_of(m, "host:web1"), exposure_of(m, "host:lone")) == (
        "internet",
        "restricted",
        "",
    )
    hosts = [web, db]
    code = [
        CodeCrypto("dev", "other", "1", [("rsa", "", "vulnerable")]),
        CodeCrypto("dev", "code:myapp", "1", [("aes", "", "other")]),
    ]
    devs = device_crypto(m.devices)
    weigh(m, hosts, code, devs)
    assert [h.project for h in hosts] == ["host:db1", "host:web1"]  # internet first
    assert [c.project for c in code] == ["code:myapp", "other"]  # external-auth before unknown
    assert devs[0].project == "net:fw-edge-01" and devs[0].exposure == "internet"
    lines = host_lines(hosts)
    assert "  sysadm         host:db1@pinned-1  [internet]" in lines
    assert "    tls        8443 classical (X25519, TLSv1.3)" in lines
    s = pqc_hosts_section(hosts).text()
    assert "**1** of 2 TLS listeners negotiate one." in s and "| internet |" in s


def test_pqc_report_trends_for_hosts_code_and_devices():
    from datetime import date

    from vulnflow.pqc import CodeCrypto, DeviceCrypto
    from vulnflow.report import pqc_code_section, pqc_devices_section, pqc_hosts_section, pqc_state

    web, db = _pqc_hosts()
    code = [CodeCrypto("dev", "a", "1", [("rsa", "", "vulnerable")])]
    devs = [DeviceCrypto("network", "net:fw", "1", [("tls", "x25519", "vulnerable")])]
    state = pqc_state([], date(2026, 12, 1), [web, db], code, devs)
    assert state["facts"] == {
        "sshd": [1, 2],
        "ssh_client": [0, 0],
        "tls": [1, 2],
        "certs": [0, 1],
        "code": [0, 1],
        "devices": [0, 1],
    }
    assert "facts" not in pqc_state([], date(2026, 12, 1))  # the weekly report's state, as before
    db.ssh_pq = True  # a month later the db1 sshd offers mlkem
    text = pqc_hosts_section([web, db], state).text()
    assert (
        "**2** of 2 sshd offer a post-quantum hybrid key exchange. "
        "Last report (2026-12-01): 1 of 2 (+1 now)." in text
    )
    assert (
        "Last report (2026-12-01): 0 of 1 free of them (+0 now)." in pqc_code_section(code, state).text()
    )
    assert "Last report" not in pqc_devices_section(devs, {"date": "2026-11-01"}).text()  # no facts then


def test_pqc_attention_rows_and_file_for_the_views(tmp_path, monkeypatch):
    from datetime import UTC, datetime, timedelta

    from vulnflow import pqcfile
    from vulnflow.pqc import CodeCrypto, DeviceCrypto, Seen, attention_from_json
    from vulnflow.tui import pqc_lines

    web, db = _pqc_hosts()
    db.exposure, web.exposure = "internet", "restricted"
    code = [CodeCrypto("dev", "code:a", "1", [("rsa", "", "vulnerable"), ("ML-KEM-768", "", "pq")])]
    devs = [DeviceCrypto("network", "net:fw", "1", [("tls", "x25519", "vulnerable")], "internet")]
    seen = [Seen("sysadm", "host:web1", "13", "openssl", "3.0.17", False, 1)]
    now = datetime(2026, 12, 16, 10, 0, tzinfo=UTC)
    doc = pqcfile.snapshot(seen, [db, web], code, devs, now)
    assert doc["format"] == 1 and doc["at"] == "2026-12-16T10:00:00+00:00"
    assert doc["libraries"] == [
        {"team": "sysadm", "library": "openssl", "ready": 0, "not_yet": 1, "unknown": 0}
    ]
    doc = json.loads(json.dumps(doc))  # as the views read it
    rows = attention_from_json(doc)
    assert [(r.exposure, r.kind, r.state) for r in rows] == [
        ("internet", "sshd", "classical key exchange"),
        ("internet", "device", "quantum-vulnerable"),
        ("", "code", "quantum-vulnerable"),  # unknown exposure sorts with internal
        ("", "code", "post-quantum"),
        ("restricted", "tls", "classical key exchange"),
        ("restricted", "certificate", "quantum-vulnerable"),
        ("restricted", "sshd", "post-quantum"),
        ("restricted", "tls", "post-quantum"),
    ]
    assert {r.team for r in attention_from_json(doc, {"dev"})} == {"dev"}  # per team

    path = tmp_path / "pqc.json"
    assert pqcfile.read(path)[0] is None and pqcfile.due(path, now)
    path.write_text("")
    assert pqcfile.read(path) == (None, "no dt2dojo round has written the post-quantum inventory yet")
    ino = path.stat().st_ino
    from vulnflow.fixfile import write

    write(path, doc)
    assert path.stat().st_ino == ino  # in place: the bind mounts pin the inode
    assert pqcfile.read(path)[0] == doc
    assert not pqcfile.due(path, now + timedelta(hours=5))
    assert pqcfile.due(path, now + timedelta(hours=6))
    lines = pqc_lines(doc, "", 100, now + timedelta(hours=1))
    assert lines[0] == "Post-quantum inventory as of 2026-12-16T10:00:00+00:00 (1.0 h ago)"
    assert any(x.startswith("internet       classical key exchange  sshd") for x in lines)
    assert "old: is dt2dojo running?" in pqc_lines(doc, "", 100, now + timedelta(days=2))[0]
    assert pqc_lines(None, "", 80) == [
        "data/pqc.json: not written yet (dt2dojo writes it every few hours)"
    ]

    # update: reads DT through the same functions as `vulnflow pqc`, only when due
    import vulnflow.pqc as pqc

    inv, m = load_estate(tmp_path)
    calls: list = []

    def readiness(inv, dt, cache=None):
        calls.append("r")
        return seen, []

    monkeypatch.setattr(pqc, "readiness", readiness)
    monkeypatch.setattr(pqc, "host_crypto", lambda inv, dt, trusted, cache=None: ([db], []))
    monkeypatch.setattr(pqc, "code_crypto", lambda inv, dt, cache=None: ([], []))
    assert pqcfile.update(inv, None, tmp_path, m, now + timedelta(hours=1)) == (False, [])
    assert pqcfile.update(inv, None, tmp_path, m, now + timedelta(hours=7)) == (True, [])
    written = pqcfile.read(path)[0]
    assert calls == ["r"] and written is not None and written["hosts"][0]["project"] == "host:db1"
    monkeypatch.setattr(pqc, "code_crypto", lambda inv, dt, cache=None: ([], ["DT down"]))
    before = path.read_text()
    assert pqcfile.update(inv, None, tmp_path, m, force=True) == (False, ["DT down"])
    assert path.read_text() == before  # an error leaves the old file


def test_tui_has_a_pqc_tab():
    from vulnflow.tui import TABS

    assert TABS[5] == "PQC"
