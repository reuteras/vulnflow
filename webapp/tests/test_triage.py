"""#140 phase 2b: the [triage.*] form."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest
from test_edit import csrf, make_client

from vulnflow_web import forms_triage, store

TEAMS = (
    '[teams.dev]\nname = "Development"\nchat_mention = ""\n'
    '[teams.ops]\nname = "Ops"\nchat_mention = ""\n'
)
SOON = (dt.date.today() + dt.timedelta(days=90)).isoformat()
MACHINES = f"""# rules reviewed by the team
[triage.sqoop]
vulnerabilities = ["PYSEC-2023-314"]
component = "apache-airflow"
justification = "CODE_NOT_PRESENT"
reason = "sqoop provider is not installed"
review_by = {SOON}

[hosts.web1]
team = "dev"
"""


@pytest.fixture
def files(tmp_path: Path) -> dict[str, Path]:
    (tmp_path / "inventory.toml").write_text(TEAMS)
    m = tmp_path / "machines.toml"
    m.write_text(MACHINES)
    return {"m": m, "inv": tmp_path / "inventory.toml", "hist": tmp_path / "history"}


def rule(**kw: object) -> dict[str, object]:
    base: dict[str, object] = {
        "name": "openssl-legacy",
        "action": "save",
        "vulnerabilities": "CVE-2026-0001\n",
        "component": "openssl",
        "state": "NOT_AFFECTED",
        "justification": "CODE_NOT_REACHABLE",
        "response": "",
        "reason": "legacy provider is not loaded",
        "review_by": SOON,
        "teams": ["ops"],
    }
    return {**base, **kw}


def test_rules_and_apply(files):
    (r,) = forms_triage.rules(MACHINES)
    assert r["name"] == "sqoop" and r["review_by"] == SOON and r["justification"] == "CODE_NOT_PRESENT"
    new, what = forms_triage.apply(MACHINES, rule(), ["dev", "ops"])
    assert what == "[triage.openssl-legacy] added" and "# rules reviewed by the team" in new
    assert "[triage.sqoop]" in new and "[hosts.web1]" in new and 'teams = ["ops"]' in new
    assert store.check(new, files["inv"]) == ""
    gone, what = forms_triage.apply(new, {"name": "sqoop", "action": "delete"}, ["dev", "ops"])
    assert (
        "[triage.sqoop]" not in gone and "[triage.openssl-legacy]" in gone and what.endswith("deleted")
    )


@pytest.mark.parametrize(
    "bad",
    [
        {"review_by": (dt.date.today() + dt.timedelta(days=400)).isoformat()},  # over a year
        {"response": "WILL_NOT_FIX"},  # response only with EXPLOITABLE
        {"state": "EXPLOITABLE", "justification": ""},  # EXPLOITABLE needs a response
        {"state": "FALSE_POSITIVE"},  # justification only with NOT_AFFECTED
        {"reason": ""},
        {"review_by": "next year"},
    ],
)
def test_the_loaders_limits_show_on_the_preview(files, monkeypatch, bad):
    c = make_client(files, monkeypatch, ["vulnflow-config-admin"])
    page = c.post("/config/triage/preview", data={"csrf": csrf(c), **rule(**bad)})
    assert page.status_code == 200 and b"Not accepted by vulnflow" in page.data
    assert b'action="/config/save"' not in page.data


def test_save_a_new_rule_and_refuse_a_duplicate_name(files, monkeypatch):
    c = make_client(files, monkeypatch, ["vulnflow-config-admin"])
    assert b"sqoop" in c.get("/config/triage").data
    page = c.post("/config/triage/preview", data={"csrf": csrf(c), "new": "1", **rule()})
    assert b"vulnflow accepts the result" in page.data
    new, what = forms_triage.apply(MACHINES, rule(), ["dev", "ops"])
    save = {"csrf": csrf(c), "new": new, "base": store.sha(MACHINES), "what": what}
    assert c.post("/config/save", data=save).status_code == 200
    assert "[triage.openssl-legacy]" in files["m"].read_text()
    dup = c.post("/config/triage/preview", data={"csrf": csrf(c), "new": "1", **rule(name="sqoop")})
    assert dup.status_code == 400


def test_viewers_cannot_edit_rules(files, monkeypatch):
    c = make_client(files, monkeypatch, ["vulnflow-dev-viewer"])
    assert c.get("/config/triage").status_code == 403
    assert c.post("/config/triage/preview", data={"csrf": csrf(c), **rule()}).status_code == 403
