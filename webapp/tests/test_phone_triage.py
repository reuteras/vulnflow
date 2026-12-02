"""#198: triage from a phone. Findings with the read-only key, decisions to the queue."""

from __future__ import annotations

import datetime as dt
import secrets
import time
from pathlib import Path
from typing import Any

import pytest
from test_edit import csrf

from vulnflow import triagequeue
from vulnflow.clients import DTProject
from vulnflow_web import checks, create_app, triage_view

TEAMS = '[teams.ops]\nname = "Ops"\nchat_mention = ""\n[teams.dev]\nname = "Dev"\nchat_mention = ""\n'
SOON = (dt.date.today() + dt.timedelta(days=60)).isoformat()


def finding(comp: str, vuln: str, kev: bool = False) -> dict[str, Any]:
    return {
        "component": {"uuid": f"c-{comp}", "name": comp, "version": "3.0.15"},
        "vulnerability": {
            "uuid": f"v-{vuln}",
            "vulnId": vuln,
            "severity": "HIGH",
            "isKev": kev,
            "description": "A <script>bad</script> thing.",
        },
        "analysis": {},
    }


class FakeDT:
    """Only the read calls the page uses; no write method exists."""

    def __init__(self) -> None:
        now = time.time()
        self.loads = 0
        self.projects = {
            "team-ops": [
                DTProject("p1", "host:web1", "debian-13", True, ["team-ops"], now),
                DTProject("p2", "host:web2", "debian-13", True, ["team-ops"], now),
            ],
            "team-dev": [DTProject("p3", "host:build", "debian-13", True, ["team-dev"], now)],
        }
        self.found = {
            "p1": [finding("openssl", "CVE-2026-0001", kev=True), finding("zlib", "CVE-2026-0002")],
            "p2": [finding("openssl", "CVE-2026-0001", kev=True)],
            "p3": [finding("curl", "CVE-2026-0003")],
        }

    def projects_by_tag(self, tag: str) -> list[DTProject]:
        if tag == "team-ops":
            self.loads += 1
        return self.projects.get(tag, [])

    def findings(self, uuid: str, suppressed: bool = False) -> list[dict[str, Any]]:
        return self.found[uuid]


@pytest.fixture
def files(tmp_path: Path) -> dict[str, Path]:
    (tmp_path / "inventory.toml").write_text(TEAMS)
    m = tmp_path / "machines.toml"
    m.write_text('[hosts.web1]\nteam = "ops"\n')
    return {
        "m": m,
        "inv": tmp_path / "inventory.toml",
        "hist": tmp_path / "history",
        "queue": tmp_path / "triage-requests.jsonl",
    }


def client(files: dict[str, Path], monkeypatch: pytest.MonkeyPatch, groups: list[str], **kw: Any) -> Any:
    fake = kw.get("fake") or FakeDT()
    monkeypatch.setattr(checks, "client", lambda env: fake)
    env = {
        "VULNFLOW_OIDC_ISSUER": "https://idp.example.ts.net",
        "VULNFLOW_WEB_URL": "https://vf.example.ts.net",
        "VULNFLOW_WEB_OIDC_SECRET": secrets.token_hex(32),
        "VULNFLOW_WEB_SESSION_KEY": secrets.token_hex(32),
        "VULNFLOW_MACHINES": str(files["m"]),
        "VULNFLOW_INVENTORY": str(files["inv"]),
        "VULNFLOW_CONFIG_HISTORY": str(files["hist"]),
        "DT_PUBLIC_UI_URL": "https://vf.example.ts.net:8443",
        "OPENCVE_URL": "https://vf.example.ts.net:8480",
    }
    if kw.get("queue", True):
        env["VULNFLOW_TRIAGE_QUEUE"] = str(files["queue"])
    app = create_app(env)
    app.config["TESTING"] = True
    oidc = app.extensions["authlib.integrations.flask_client"].tsidp
    monkeypatch.setattr(oidc, "authorize_access_token", lambda: {"access_token": "t"})
    monkeypatch.setattr(
        oidc, "userinfo", lambda token: {"sub": "1", "username": "alice", "groups": groups}
    )
    c = app.test_client()
    c.get("/auth/callback")
    c.get("/")
    return c


def url(p: str, comp: str, vuln: str) -> str:
    return f"/triage/finding?p={p}&c=c-{comp}&v=v-{vuln}"


def decide(c: Any, p: str = "p1", **kw: str) -> Any:
    form = {
        "csrf": csrf(c),
        "p": p,
        "c": "c-openssl",
        "v": "v-CVE-2026-0001",
        "decision": "not_affected",
        "justification": "CODE_NOT_REACHABLE",
        "reason": "  legacy provider\nis not loaded ",
        "review_by": SOON,
        **kw,
    }
    return c.post("/triage/decide", data=form)


def test_list_shows_only_the_users_teams_most_urgent_first(files, monkeypatch):
    c = client(files, monkeypatch, ["vulnflow-ops-viewer"])
    page = c.get("/triage").data.decode()
    assert "CVE-2026-0001" in page and "CVE-2026-0002" in page and "CVE-2026-0003" not in page
    assert page.index("CVE-2026-0001") < page.index("CVE-2026-0002")  # KEV first
    assert 'class="badge kev"' in page and "3 finding(s)" in page
    assert "CVE-2026-0002" not in c.get("/triage?q=openssl").data.decode()
    assert "CVE-2026-0003" not in c.get("/triage?team=dev").data.decode()  # not their team
    soc = client(files, monkeypatch, ["vulnflow-soc"])
    assert "CVE-2026-0003" in soc.get("/triage").data.decode()


def test_list_is_cached(files, monkeypatch):
    fake = FakeDT()
    c = client(files, monkeypatch, ["vulnflow-ops-viewer"], fake=fake)
    c.get("/triage")
    c.get("/triage?q=zlib")
    c.get("/triage?reload=1")  # within a minute: still the cached list
    assert fake.loads == 1


def test_viewer_sees_a_finding_but_cannot_decide(files, monkeypatch):
    c = client(files, monkeypatch, ["vulnflow-ops-viewer"])
    page = c.get(url("p1", "openssl", "CVE-2026-0001"))
    text = page.data.decode()
    assert page.status_code == 200 and "needs a triager or admin role" in text
    assert "&lt;script&gt;" in text and "<script>" not in text  # escaped
    assert "https://vf.example.ts.net:8443/components/c-openssl" in text
    assert "https://vf.example.ts.net:8480/cve/CVE-2026-0001" in text
    assert decide(c).status_code == 403 and not files["queue"].exists()
    assert c.get(url("p3", "curl", "CVE-2026-0003")).status_code == 404  # dev's finding


def test_triager_queues_a_decision(files, monkeypatch):
    c = client(files, monkeypatch, ["vulnflow-ops-triager"])
    form = c.get(url("p1", "openssl", "CVE-2026-0001")).data.decode()
    assert 'action="/triage/decide"' in form and "Other hosts (1): web2@debian-13" in form
    r = decide(c)
    assert r.status_code == 302 and "/triage/requests" in r.headers["Location"]
    (req,) = triagequeue.pending(files["queue"])
    assert (req.user, req.team, req.project_uuid, req.state) == ("alice", "ops", "p1", "NOT_AFFECTED")
    assert req.reason == "legacy provider is not loaded" and req.groups == ["vulnflow-ops-triager"]
    assert "queued" in c.get("/triage").data.decode()
    assert "Queued by alice" in c.get(url("p1", "openssl", "CVE-2026-0001")).data.decode()
    again = decide(c)  # the same finding while it waits
    assert again.status_code == 400 and b"already queued" in again.data
    assert len(triagequeue.pending(files["queue"])) == 1
    listing = c.get("/triage/requests").data.decode()
    assert "legacy provider is not loaded" in listing and "queued" in listing


def test_one_decision_for_every_host(files, monkeypatch):
    c = client(files, monkeypatch, ["vulnflow-ops-admin"])
    assert decide(c, also="host").status_code == 302
    assert sorted(r.project_uuid for r in triagequeue.pending(files["queue"])) == ["p1", "p2"]


def test_decision_is_checked_before_it_is_queued(files, monkeypatch):
    c = client(files, monkeypatch, ["vulnflow-admin"])
    bad = decide(c, decision="accept_will_not_fix", review_by="")
    assert bad.status_code == 400 and b"an accepted risk needs a review date" in bad.data
    assert decide(c, reason=" ").status_code == 400
    assert decide(c, decision="suppress").status_code == 400
    assert decide(c, csrf="wrong").status_code == 400
    assert not files["queue"].exists()
    ok = decide(c, decision="accept_can_not_fix", justification="CODE_NOT_REACHABLE")
    assert ok.status_code == 302
    (req,) = triagequeue.pending(files["queue"])
    # the justification goes with NOT_AFFECTED only; the response with the accepted risk
    assert (req.state, req.response, req.justification) == ("EXPLOITABLE", "CAN_NOT_FIX", "")


def test_without_a_queue_the_page_is_read_only(files, monkeypatch):
    c = client(files, monkeypatch, ["vulnflow-admin"], queue=False)
    assert b"Deciding is off" in c.get(url("p1", "openssl", "CVE-2026-0001")).data
    assert decide(c).status_code == 404


def test_needs_a_login(files, monkeypatch):
    monkeypatch.setattr(checks, "client", lambda env: FakeDT())
    app = create_app(
        {
            "VULNFLOW_OIDC_ISSUER": "https://idp.example.ts.net",
            "VULNFLOW_WEB_URL": "https://vf.example.ts.net",
            "VULNFLOW_WEB_OIDC_SECRET": secrets.token_hex(32),
            "VULNFLOW_WEB_SESSION_KEY": secrets.token_hex(32),
            "VULNFLOW_INVENTORY": str(files["inv"]),
        }
    )
    r = app.test_client().get("/triage")
    assert r.status_code == 302 and r.headers["Location"].endswith("/login")


def test_default_review_date():
    assert triage_view.default_review(dt.date(2026, 11, 30)) == "2027-02-28"
    assert triage_view.default_review(dt.date(2026, 1, 15)) == "2026-04-15"


def test_start_page_has_a_triage_card(files, monkeypatch):
    c = client(files, monkeypatch, ["vulnflow-ops-viewer"])
    page = c.get("/").data.decode()
    card = page[page.index("<ul>") :]
    assert '<li><a href="/triage"><strong>Triage</strong>' in card
    assert card.index("Triage") < card.index("</ul>")


def test_no_triage_card_without_dt(files, monkeypatch):
    monkeypatch.setattr(checks, "client", lambda env: None)
    app = create_app(
        {
            "VULNFLOW_OIDC_ISSUER": "https://idp.example.ts.net",
            "VULNFLOW_WEB_URL": "https://vf.example.ts.net",
            "VULNFLOW_WEB_OIDC_SECRET": secrets.token_hex(32),
            "VULNFLOW_WEB_SESSION_KEY": secrets.token_hex(32),
            "VULNFLOW_INVENTORY": str(files["inv"]),
        }
    )
    assert b'href="/triage"><strong>' not in app.test_client().get("/").data


def test_header_counts_queued_decisions(files, monkeypatch):
    c = client(files, monkeypatch, ["vulnflow-ops-triager"])
    assert 'href="/triage/requests" title="decisions waiting for the next dt2dojo round">0 queued' in (
        c.get("/").data.decode()
    )
    assert decide(c, also="host").status_code == 302
    page = c.get("/triage").data.decode()
    assert 'class="queued waiting"' in page and ">2 queued</a>" in page
    (first, _) = triagequeue.pending(files["queue"])
    triagequeue.record(files["queue"], first.id, "written")
    assert ">1 queued</a>" in c.get("/config").data.decode()  # on every page
    # another team's waiting decisions are not counted for someone who can't see them
    dev = client(files, monkeypatch, ["vulnflow-dev-viewer"])
    assert ">0 queued</a>" in dev.get("/").data.decode()


def test_no_counter_without_a_queue(files, monkeypatch):
    c = client(files, monkeypatch, ["vulnflow-admin"], queue=False)
    assert "queued</a>" not in c.get("/").data.decode()


def test_same_decision_elsewhere_by_kind(files, monkeypatch):
    fake = FakeDT()
    now = time.time()
    for uuid, name in (("p4", "container:nginx"), ("p5", "container:redis"), ("p6", "net:fw1")):
        fake.projects["team-ops"].append(DTProject(uuid, name, "1", True, ["team-ops"], now))
        fake.found[uuid] = [finding("openssl", "CVE-2026-0001")]
    fake.projects["team-dev"].append(DTProject("p7", "container:dev", "1", True, ["team-dev"], now))
    fake.found["p7"] = [finding("openssl", "CVE-2026-0001")]
    c = client(files, monkeypatch, ["vulnflow-ops-triager"], fake=fake)
    page = c.get(url("p1", "openssl", "CVE-2026-0001")).data.decode()
    assert (
        page.index("Other hosts (1): web2@debian-13")
        < page.index("Other containers (2): nginx@1, redis@1")
        < page.index("Other network devices (1): fw1@1")
    )
    assert "dev@1" not in page  # another team's: not offered
    assert decide(c, also="container").status_code == 302
    assert sorted(r.project_uuid for r in triagequeue.pending(files["queue"])) == ["p1", "p4", "p5"]
    # a kind that isn't on the form adds nothing
    assert decide(c, p="p2", also="bogus").status_code == 302
    assert sorted(r.project_uuid for r in triagequeue.pending(files["queue"])) == [
        "p1",
        "p2",
        "p4",
        "p5",
    ]


def test_other_group_names_are_shortened():
    from vulnflow.findrows import FindingRow

    rows = [
        FindingRow("ops", f"host:h{i}", "", f"p{i}", "openssl", "3", "c", "CVE-1", "v", "HIGH")
        for i in range(8)
    ]
    (g,) = triage_view.other_groups(rows, rows[0], {"ops"})
    assert g.label == "Other hosts" and g.names == "h1, h2, h3, h4, h5 and 2 more"
    assert triage_view.kind_of("svc") == "" and triage_view.kind_of("repo:x") == ""


def test_queued_findings_can_be_hidden(files, monkeypatch):
    c = client(files, monkeypatch, ["vulnflow-ops-triager"])
    assert "hide 0 queued" not in c.get("/triage").data.decode()  # nothing queued: no link
    assert decide(c).status_code == 302  # CVE-2026-0001 on web1
    page = c.get("/triage").data.decode()
    assert "3 finding(s)" in page and 'href="/triage?hq=1">hide 1 queued</a>' in page
    hidden = c.get("/triage?hq=1").data.decode()
    assert "2 finding(s)" in hidden and "host:web1@debian-13</span>" in hidden  # zlib on web1
    assert 'href="/triage?hq=0">show 1 queued</a>' in hidden
    assert "2 finding(s)" in c.get("/triage?q=debian").data.decode()  # remembered
    shown = c.get("/triage?q=zlib&hq=0").data.decode()
    assert "1 finding(s)" in shown and "hq=1" not in shown  # zlib isn't queued: no link
    assert "3 finding(s)" in c.get("/triage").data.decode()
