"""#140 phase 2d: the [chat.*] and [subscriptions.*] forms."""

from __future__ import annotations

from pathlib import Path

import pytest
from test_edit import csrf, make_client

from vulnflow_web import forms_chat, store

TEAMS = (
    '[teams.dev]\nname = "Development"\nchat_mention = ""\nvendors = ["linux"]\n'
    '[teams.ops]\nname = "Ops"\nchat_mention = ""\n'
)
MACHINES = """# noisy products
[chat.microsoft]
match = ["microsoft"]
min_tier = 1

[subscriptions.ops]
vendors = ["nginx"]

[subscriptions.ops.products]
openbsd = ["openssh"]
"""


@pytest.fixture
def files(tmp_path: Path) -> dict[str, Path]:
    (tmp_path / "inventory.toml").write_text(TEAMS)
    m = tmp_path / "machines.toml"
    m.write_text(MACHINES)
    return {"m": m, "inv": tmp_path / "inventory.toml", "hist": tmp_path / "history"}


def test_read_and_apply(files):
    (c,) = forms_chat.channels(MACHINES)
    assert c == {"name": "microsoft", "match": ["microsoft"], "min_tier": "1"}
    subs = {s["team"]: s for s in forms_chat.subscriptions(MACHINES, ["dev", "ops"])}
    assert subs["ops"] == {"team": "ops", "vendors": ["nginx"], "products": ["openbsd:openssh"]}
    assert subs["dev"]["vendors"] == []
    new, what = forms_chat.apply_channel(
        MACHINES, {"name": "kernel", "action": "save", "match": "linux:linux_kernel\n"}
    )
    assert what == "[chat.kernel] added" and "[chat.microsoft]" in new and "# noisy products" in new
    assert store.check(new, files["inv"]) == ""
    edited, _ = forms_chat.apply_channel(
        MACHINES, {"name": "microsoft", "action": "save", "match": "microsoft"}
    )
    assert "min_tier" not in edited  # blank: the team channel's tier
    gone, _ = forms_chat.apply_channel(MACHINES, {"name": "microsoft", "action": "delete"})
    assert "[chat" not in gone and "[subscriptions.ops]" in gone
    subs_new, what = forms_chat.apply_subscriptions(
        MACHINES,
        {"team": "ops", "vendors": "nginx", "products": "openbsd:openssh\npostgresql:postgresql"},
    )
    assert 'postgresql = ["postgresql"]' in subs_new and store.check(subs_new, files["inv"]) == ""
    removed, what = forms_chat.apply_subscriptions(
        MACHINES, {"team": "ops", "vendors": "", "products": ""}
    )
    assert "[subscriptions" not in removed and what.endswith("removed")


@pytest.mark.parametrize(
    "form",
    [
        {"form": "channel", "new": "1", "name": "soc", "action": "save", "match": "linux"},  # reserved
        {"form": "channel", "name": "kernel", "action": "save", "match": "Linux Kernel"},  # not NVD
        {"form": "channel", "name": "kernel", "action": "save", "match": "linux", "min_tier": "7"},
    ],
)
def test_the_loader_decides(files, monkeypatch, form):
    c = make_client(files, monkeypatch, ["vulnflow-config-admin"])
    page = c.post("/config/chat/preview", data={"csrf": csrf(c), **form})
    assert b"Not accepted by vulnflow" in page.data and b'action="/config/save"' not in page.data


def test_warning_effects_and_viewers(files, monkeypatch):
    c = make_client(files, monkeypatch, ["vulnflow-config-admin"])
    assert b"microsoft" in c.get("/config/chat").data
    # dev subscribes to the whole vendor linux: OpenCVE reports "linux", so this never fires
    page = c.post(
        "/config/chat/preview",
        data={
            "csrf": csrf(c),
            "form": "channel",
            "name": "kernel",
            "action": "save",
            "match": "linux:linux_kernel",
        },
    )
    assert b"vulnflow accepts the result" in page.data and b"warnings" in page.data
    assert b"chat-up" in page.data
    assert (
        c.post(
            "/config/chat/preview", data={"csrf": csrf(c), "form": "subscriptions", "team": "nope"}
        ).status_code
        == 400
    )
    v = make_client(files, monkeypatch, ["vulnflow-soc"])
    assert v.get("/config/chat").status_code == 403
