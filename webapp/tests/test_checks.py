"""#140 phase 3: dry runs with a read-only DT (a fake here)."""

from __future__ import annotations

import datetime as dt
import time
from pathlib import Path
from typing import Any

import pytest
from test_edit import csrf, make_client
from test_triage import rule

from vulnflow.clients import DTProject
from vulnflow_web import checks

TEAMS = '[teams.ops]\nname = "Ops"\nchat_mention = ""\n[teams.dev]\nname = "Dev"\nchat_mention = ""\n'
SOON = (dt.date.today() + dt.timedelta(days=90)).isoformat()
MACHINES = f"""[hosts.web1]
team = "ops"

[hosts.old1]
team = "ops"

[triage.sqoop]
vulnerabilities = ["CVE-2026-0002"]
component = "apache-airflow"
reason = "not installed"
review_by = {SOON}
"""


class FakeDT:
    """Only the read calls the dry runs use; no write method exists."""

    def __init__(self, fail: bool = False) -> None:
        self.fail = fail
        now = time.time()
        self.projects = {
            "team-ops": [DTProject("p1", "host:web1", "debian-13", True, ["team-ops"], now - 3600)],
            "kind-host": [
                DTProject("p1", "host:web1", "debian-13", True, ["kind-host"], now - 3600),
                DTProject("p2", "host:old1", "debian-13", True, ["kind-host"], now - 9 * 86400),
            ],
        }

    def projects_by_tag(self, tag: str) -> list[DTProject]:
        if self.fail:
            raise OSError("connection refused")
        return self.projects.get(tag, [])

    def findings(self, uuid: str, suppressed: bool = False) -> list[dict[str, Any]]:
        return [
            {
                "component": {"uuid": "c1", "name": "openssl", "version": "3.0.15"},
                "vulnerability": {"uuid": "v1", "vulnId": "CVE-2026-0001", "aliases": []},
                "analysis": {},
            }
        ]

    def components(self, uuid: str) -> list[dict[str, Any]]:
        return [
            {
                "name": "openssl",
                "version": "3.0.15",
                "cpe": "cpe:2.3:a:openssl:openssl:3.0.15:*:*:*:*:*:*:*",
            }
        ]


@pytest.fixture
def files(tmp_path: Path) -> dict[str, Path]:
    (tmp_path / "inventory.toml").write_text(TEAMS)
    m = tmp_path / "machines.toml"
    m.write_text(MACHINES)
    return {"m": m, "inv": tmp_path / "inventory.toml", "hist": tmp_path / "history"}


def test_functions(files):
    hosts = checks.stale_hosts(FakeDT(), files["m"], files["inv"])  # type: ignore[arg-type]
    assert hosts.error == "" and any(x.startswith("STALE  old1") for x in hosts.lines)
    assert any(x.startswith("ok     web1") for x in hosts.lines)
    tri = checks.triage(FakeDT(), files["m"], files["inv"])  # type: ignore[arg-type]
    assert tri.lines == ["unused sqoop: matches no open finding"]
    broken = checks.stale_hosts(FakeDT(fail=True), files["m"], files["inv"])  # type: ignore[arg-type]
    assert "connection refused" in broken.error and broken.lines == []


def test_page_without_dt(files, monkeypatch):
    c = make_client(files, monkeypatch, ["vulnflow-soc"])
    assert b"Not available" in c.get("/config/checks").data


def test_page_and_triage_preview_with_dt(files, monkeypatch):
    monkeypatch.setattr(checks, "client", lambda env: FakeDT())
    c = make_client(files, monkeypatch, ["vulnflow-config-admin"])
    page = c.get("/config/checks?run=hosts")
    assert b"STALE  old1" in page.data
    assert b"unused sqoop" in c.get("/config/checks?run=triage").data
    # the preview runs the rule being edited against the unsaved file
    prev = c.post("/config/triage/preview", data={"csrf": csrf(c), "new": "1", **rule(teams=[])})
    assert b"What this rule would do now" in prev.data
    assert b"would  ops/host:web1" in prev.data and b"CVE-2026-0001" in prev.data
    assert files["m"].read_text() == MACHINES  # nothing saved
