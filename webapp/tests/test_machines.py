"""#140 phase 2c: the [groups.*] and [hosts.*] forms."""

from __future__ import annotations

from pathlib import Path

import pytest
from test_edit import csrf, make_client

from vulnflow_web import forms_machines, store

TEAMS = (
    '[teams.dev]\nname = "Development"\nchat_mention = ""\n'
    '[teams.ops]\nname = "Ops"\nchat_mention = ""\n'
)
MACHINES = """[groups.servers]
team = "ops"
scans = ["system", "containers"]
hosts = ["web1", "db1"]

# web1 faces the internet
[hosts.web1]
exposure = "internet"
criticality = "high"

[hosts.web1.images]
"nginx" = { exposure = "internet" }

[hosts.lone]
team = "dev"
"""


@pytest.fixture
def files(tmp_path: Path) -> dict[str, Path]:
    (tmp_path / "inventory.toml").write_text(TEAMS)
    m = tmp_path / "machines.toml"
    m.write_text(MACHINES)
    return {"m": m, "inv": tmp_path / "inventory.toml", "hist": tmp_path / "history"}


def test_read_groups_and_hosts():
    (g,) = forms_machines.groups(MACHINES)
    assert (
        g["name"] == "servers"
        and g["hosts"] == ["web1", "db1"]
        and g["scans"] == ["system", "containers"]
    )
    hosts = {h["name"]: h for h in forms_machines.hosts(MACHINES)}
    assert list(hosts) == ["web1", "db1", "lone"]
    assert hosts["web1"]["group"] == "servers" and hosts["web1"]["exposure"] == "internet"
    assert hosts["web1"]["kept"] == ["images"] and hosts["db1"]["team"] == ""  # inherits


def test_host_form_changes_only_its_keys(files):
    form = {"name": "web1", "action": "save", "criticality": "critical", "exposure": "internet"}
    new, what = forms_machines.apply_host(MACHINES, form)
    assert what == "host web1 changed" and 'criticality = "critical"' in new
    assert "[hosts.web1.images]" in new and "# web1 faces the internet" in new  # kept
    assert "[groups.servers]" in new and "[hosts.lone]" in new
    assert store.check(new, files["inv"]) == ""
    # blank = inherit: removing every override removes the host's table, the group stays
    bare, _ = forms_machines.apply_host(MACHINES, {"name": "lone", "action": "save"})
    assert "[hosts.lone]" not in bare
    scans, _ = forms_machines.apply_host(
        MACHINES, {"name": "db1", "action": "save", "scans_set": "1", "scans": ["system"]}
    )
    assert '[hosts.db1]\nscans = ["system"]' in scans


def test_new_host_joins_a_group_and_delete_leaves_it(files):
    new, what = forms_machines.apply_host(
        MACHINES, {"name": "app1", "action": "save", "join_group": "servers"}
    )
    assert what == "host app1 added" and 'hosts = ["web1", "db1", "app1"]' in new
    assert store.check(new, files["inv"]) == ""
    gone, _ = forms_machines.apply_host(new, {"name": "web1", "action": "delete"})
    assert 'hosts = ["db1", "app1"]' in gone and "[hosts.web1]" not in gone


def test_group_form(files):
    new, what = forms_machines.apply_group(
        MACHINES,
        {
            "name": "laptops",
            "action": "save",
            "team": "dev",
            "kind": "macos",
            "scans": ["brew"],
            "hosts": "mbp\n",
        },
    )
    assert what == "[groups.laptops] added" and store.check(new, files["inv"]) == ""
    changed, _ = forms_machines.apply_group(
        MACHINES,
        {"name": "servers", "action": "save", "team": "ops", "scans": ["system"], "hosts": "web1\ndb1"},
    )
    assert 'scans = ["system"]' in changed and "[hosts.web1.images]" in changed


@pytest.mark.parametrize(
    "form, msg",
    [
        (
            {"form": "host", "name": "lone", "action": "save", "join_group": "", "review": "2027-01-01"},
            b"review",
        ),
        ({"form": "group", "name": "more", "action": "save", "hosts": "web1"}, b"web1"),  # in two groups
        ({"form": "host", "name": "lone", "action": "save", "team": "nope"}, b"nope"),
    ],
)
def test_the_loader_decides(files, monkeypatch, form, msg):
    c = make_client(files, monkeypatch, ["vulnflow-config-admin"])
    page = c.post("/config/machines/preview", data={"csrf": csrf(c), **form})
    assert b"Not accepted by vulnflow" in page.data and msg in page.data
    assert b'action="/config/save"' not in page.data


def test_page_preview_effects_and_viewers(files, monkeypatch):
    c = make_client(files, monkeypatch, ["vulnflow-config-admin"])
    page = c.get("/config/machines")
    assert page.status_code == 200 and b"servers" in page.data and b"images" in page.data
    prev = c.post(
        "/config/machines/preview",
        data={"csrf": csrf(c), "form": "host", "name": "lone", "action": "save", "team": "ops"},
    )
    assert b"vulnflow accepts the result" in prev.data and b"agent-bundle --all" in prev.data
    dup = c.post(
        "/config/machines/preview",
        data={"csrf": csrf(c), "form": "group", "new": "1", "name": "servers"},
    )
    assert dup.status_code == 400
    v = make_client(files, monkeypatch, ["vulnflow-soc"])
    assert v.get("/config/machines").status_code == 403
