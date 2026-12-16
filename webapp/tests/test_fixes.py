"""#216: the start page's fixes view, from the file dt2dojo writes (no DT, no tracker)."""

from __future__ import annotations

import json
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from vulnflow_web import create_app, fixes_view

TEAMS = '[teams.ops]\nname = "Ops"\nchat_mention = ""\n[teams.dev]\nname = "Dev"\nchat_mention = ""\n'
NOW = datetime(2026, 12, 2, 10, 30, tzinfo=UTC)


def doc(at: datetime = NOW) -> dict[str, Any]:
    return {
        "format": 1,
        "at": at.isoformat(timespec="seconds"),
        "tracker_age_days": 0.4,
        "fixes": [
            {
                "kind": "package",
                "fix": "libxml2 (trixie) -> 2.9.14-1",
                "changes": [],
                "tier": 2,
                "kev": False,
                "needs_action": True,
                "vulnerabilities": ["DEBIAN-CVE-2026-1"],
                "teams": {
                    "ops": {"findings": 2, "projects": ["host:web1@13", "host:web2@13"]},
                    "dev": {"findings": 1, "projects": ["host:build@13"]},
                },
            },
            {
                "kind": "image",
                "fix": "container:app@1: update or rebuild the image",
                "changes": ["undici 6.0.0 -> 6.21.2"],
                "tier": 3,
                "kev": False,
                "needs_action": False,
                "vulnerabilities": ["GHSA-x"],
                "teams": {"dev": {"findings": 1, "projects": ["container:app@1"]}},
            },
        ],
        "without_fix": [
            {
                "vuln_id": "CVE-2026-9",
                "component": "openssl",
                "version": "3.0.15",
                "tier": 1,
                "kev": True,
                "why": "no fixed version recorded",
                "teams": {"ops": ["host:web1@13"], "dev": ["host:build@13"]},
            }
        ],
        "waiting": {"Debian has no fix yet": {"ops": 4, "dev": 7}},
        "errors": [],
    }


def test_view_shows_only_the_viewers_teams():
    v = fixes_view.build(doc(), {"ops"}, now=NOW + timedelta(minutes=30))
    assert [f.fix for f in v.urgent] == ["libxml2 (trixie) -> 2.9.14-1"]
    assert v.urgent[0].findings == 2 and v.urgent[0].projects == ["host:web1@13", "host:web2@13"]
    assert v.urgent[0].teams == ["ops"]
    assert v.rest == []  # the image fix is dev's only
    assert [(w.vuln_id, w.projects) for w in v.without_fix] == [("CVE-2026-9", ["host:web1@13"])]
    assert v.waiting == [("Debian has no fix yet", 4)]
    assert v.age_hours == pytest.approx(0.5) and not v.stale
    both = fixes_view.build(doc(), {"ops", "dev"}, team="dev", now=NOW)
    assert both.urgent[0].findings == 1 and [f.kind for f in both.rest] == ["image"]
    assert fixes_view.build(doc(), {"ops"}, now=NOW + timedelta(hours=3)).stale
    # a team the viewer can't see is no filter at all, not a way in
    assert fixes_view.build(doc(), {"ops"}, team="dev", now=NOW).urgent == []


def make(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, groups: list[str], fixes: str | None) -> Any:
    (tmp_path / "inventory.toml").write_text(TEAMS)
    (tmp_path / "machines.toml").write_text("")
    env = {
        "VULNFLOW_OIDC_ISSUER": "https://idp.example.ts.net",
        "VULNFLOW_WEB_URL": "https://vf.example.ts.net",
        "VULNFLOW_WEB_OIDC_SECRET": secrets.token_hex(32),
        "VULNFLOW_WEB_SESSION_KEY": secrets.token_hex(32),
        "VULNFLOW_MACHINES": str(tmp_path / "machines.toml"),
        "VULNFLOW_INVENTORY": str(tmp_path / "inventory.toml"),
    }
    if fixes is not None:
        f = tmp_path / "fixes.json"
        f.write_text(fixes)
        env["VULNFLOW_FIXES_FILE"] = str(f)
    app = create_app(env)
    app.config["TESTING"] = True
    oidc = app.extensions["authlib.integrations.flask_client"].tsidp
    monkeypatch.setattr(oidc, "authorize_access_token", lambda: {"access_token": "t"})
    monkeypatch.setattr(oidc, "userinfo", lambda token: {"sub": "1", "username": "a", "groups": groups})
    c = app.test_client()
    c.get("/auth/callback")
    return c


def test_page_lists_the_teams_fixes_without_dt(tmp_path, monkeypatch):
    old = datetime.now(UTC) - timedelta(hours=5)
    c = make(tmp_path, monkeypatch, ["vulnflow-ops-viewer"], json.dumps(doc(old)))
    assert b'href="/fixes"' in c.get("/").data
    page = c.get("/fixes").data.decode()
    assert "libxml2 (trixie) -&gt; 2.9.14-1" in page and "host:web2@13" in page
    assert "host:build@13" not in page and "container:app" not in page  # dev's
    assert "CVE-2026-9" in page and "4: Debian has no fix yet" in page
    assert "Needs action (1)" in page and "is dt2dojo running?" in page


def test_page_without_file_or_mid_write(tmp_path, monkeypatch):
    c = make(tmp_path, monkeypatch, ["vulnflow-soc"], None)
    assert b'href="/fixes"' not in c.get("/").data
    assert b"Not available" in c.get("/fixes").data
    c = make(tmp_path, monkeypatch, ["vulnflow-soc"], "")
    assert b"no dt2dojo round has written the fixes yet" in c.get("/fixes").data
    c = make(tmp_path, monkeypatch, ["vulnflow-soc"], '{"format": 1, "fi')
    assert b"being written" in c.get("/fixes").data


def test_page_needs_a_login(tmp_path, monkeypatch):
    c = make(tmp_path, monkeypatch, [], json.dumps(doc()))
    c.post("/logout", data={})  # no csrf: 400, still logged out below
    with c.session_transaction() as s:
        s.clear()
    assert c.get("/fixes").headers["Location"].endswith("/login")


def linked_doc() -> dict[str, Any]:
    d = doc()
    fix = d["fixes"][0]
    fix["sources"] = {"DEBIAN-CVE-2026-1": "OSV"}
    fix["links"] = [
        ["Debian tracker", "https://tracker.debian.org/pkg/libxml2"],
        ["bad", "javascript:alert(1)"],  # the file is ours, but the page still checks
    ]
    fix["teams"]["ops"]["components"] = {"host:web1@13": "c-1"}
    d["without_fix"][0]["source"] = "NVD"
    d["without_fix"][0]["links"] = [["Debian tracker", "https://tracker.debian.org/pkg/openssl"]]
    return d


ENV = {
    "DT_PUBLIC_UI_URL": "https://vf.example.ts.net:8181",
    "OPENCVE_URL": "https://vf.example.ts.net:8480",
    "DD_SITE_URL": "https://vf.example.ts.net:8443",
}


def test_view_links_upstream_and_our_tools():
    tools = fixes_view.Tools.from_env(ENV, triage=True)
    v = fixes_view.build(linked_doc(), {"ops"}, now=NOW, tools=tools)
    f = v.urgent[0]
    assert f.links == [("Debian tracker", "https://tracker.debian.org/pkg/libxml2")]
    assert f.vuln_links == [
        fixes_view.VulnLinks(
            "DEBIAN-CVE-2026-1",
            [
                ("Triage", "/triage?q=DEBIAN-CVE-2026-1"),
                (
                    "Dependency-Track",
                    "https://vf.example.ts.net:8181/vulnerabilities/OSV/DEBIAN-CVE-2026-1",
                ),
                ("OpenCVE", "https://vf.example.ts.net:8480/cve/CVE-2026-1"),
                ("DefectDojo", "https://vf.example.ts.net:8443/simple_search?query=DEBIAN-CVE-2026-1"),
                ("Debian security tracker", "https://security-tracker.debian.org/tracker/CVE-2026-1"),
            ],
        )
    ]
    assert f.places == [
        fixes_view.Place("host:web1@13", "https://vf.example.ts.net:8181/components/c-1"),
        fixes_view.Place("host:web2@13", ""),
    ]
    w = v.without_fix[0]
    assert w.links == [("Debian tracker", "https://tracker.debian.org/pkg/openssl")]
    assert (
        "Dependency-Track",
        "https://vf.example.ts.net:8181/vulnerabilities/NVD/CVE-2026-9",
    ) in w.tools
    # an older file and no service URLs: no links, nothing breaks
    plain = fixes_view.build(doc(), {"ops"}, now=NOW).urgent[0]
    assert plain.links == [] and plain.places[0].url == ""
    assert [x for x in plain.vuln_links[0].links if x[0] != "Debian security tracker"] == []


def test_page_shows_the_links(tmp_path, monkeypatch):
    c = make(tmp_path, monkeypatch, ["vulnflow-ops-viewer"], json.dumps(linked_doc()))
    page = c.get("/fixes").data.decode()
    assert 'href="https://tracker.debian.org/pkg/libxml2"' in page
    assert "javascript:" not in page
    assert "<details><summary>Our tools</summary>" in page
    assert 'href="https://security-tracker.debian.org/tracker/CVE-2026-9"' not in page  # no "DEBIAN-" id
    assert 'href="https://osv.dev/vulnerability/CVE-2026-9"' in page


def slim_doc() -> dict[str, Any]:
    d = doc()
    d["slimming"] = {
        "images": [
            {
                "project_uuid": "p-1",
                "image": "container:app@1+h1",
                "team": "dev",
                "judged": 30,
                "never": 3,
                "findings": 4,
                "packages": [
                    ["libxml2", "pkg:deb/debian/libxml2@2.9.14", 3],
                    ["libcurl4", "pkg:deb/debian/libcurl4@8", 1],
                ],
                "quiet": ["libgdbm6"],
            },
            {"project_uuid": "p-2", "image": "container:db@17+h1", "team": "ops", "judged": 12,
             "never": 1, "findings": 0, "packages": [], "quiet": ["libgdbm6"]},
        ],
        "counts": {
            "dev": {"judged": 1, "unjudged": 1, "sampling": 0},
            "ops": {"judged": 1, "unjudged": 0, "sampling": 2},
        },
    }  # fmt: skip
    return d


def test_view_lists_the_teams_images_to_slim():
    tools = fixes_view.Tools(dt="https://dt.example.ts.net")
    v = fixes_view.build(slim_doc(), {"dev"}, now=NOW, tools=tools)
    assert [i.image for i in v.slim] == ["container:app@1+h1"]
    app = v.slim[0]
    assert [(p.name, p.findings) for p in app.packages] == [("libxml2", 3), ("libcurl4", 1)]
    assert app.quiet == ["libgdbm6"] and app.url == "https://dt.example.ts.net/projects/p-1"
    assert v.slim_counts == {"judged": 1, "unjudged": 1, "sampling": 0}
    both = fixes_view.build(slim_doc(), {"dev", "ops"}, now=NOW)
    assert len(both.slim) == 2 and both.slim_counts["sampling"] == 2 and both.slim[0].url == ""
    assert fixes_view.build(doc(), {"dev"}, now=NOW).slim == []  # an older file has none


def test_page_shows_slimming_only_for_the_viewers_teams(tmp_path, monkeypatch):
    c = make(tmp_path, monkeypatch, ["vulnflow-dev-viewer"], json.dumps(slim_doc()))
    page = c.get("/fixes").data.decode()
    assert "Slim an image (1)" in page and "container:app@1+h1" in page
    assert "libxml2: 3 finding(s)" in page and "libgdbm6" in page
    assert "container:db@17+h1" not in page  # ops'
    assert "Not judged: 1 image(s)" in page
