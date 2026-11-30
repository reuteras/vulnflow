"""#140 phase 2a: saving machines.toml (store.py) and the [access.*] form."""

from __future__ import annotations

import json
import os
import re
import secrets
import tempfile
from pathlib import Path
from typing import Any

import pytest

from vulnflow_web import create_app, forms_access, store

TEAMS = '[teams.dev]\nname = "Development"\nchat_mention = ""\n'
MACHINES = """# hosts we run
[hosts.web1]
team = "dev"

# ---- roles
[access.config-admin]
members = ["group:admins"]  # the operators
"""


@pytest.fixture
def files(tmp_path: Path) -> dict[str, Path]:
    (tmp_path / "inventory.toml").write_text(TEAMS)
    m = tmp_path / "machines.toml"
    m.write_text(MACHINES)
    return {"m": m, "inv": tmp_path / "inventory.toml", "hist": tmp_path / "history"}


def test_check_uses_vulnflows_loader(files):
    assert store.check(MACHINES, files["inv"]) == ""
    err = store.check(MACHINES + '[access.nope]\nviewer = ["group:x"]\n', files["inv"])
    assert "not a team" in err and tempfile.gettempdir() not in err  # no temporary path


def test_save_in_place_with_history_and_audit(files):
    m, hist = files["m"], files["hist"]
    inode = os.stat(m).st_ino
    new = MACHINES.replace("group:admins", "group:ops")
    kept = store.save(m, hist, new, store.sha(MACHINES), "alice", "[access.*]")
    assert m.read_text() == new and os.stat(m).st_ino == inode  # bind mounts keep seeing it
    assert (hist / kept).read_text() == MACHINES and (hist / kept).stat().st_mode & 0o777 == 0o600
    assert hist.stat().st_mode & 0o777 == 0o700
    line = json.loads((hist / "audit.jsonl").read_text())
    assert line["user"] == "alice" and line["after"] == store.sha(new) and line["kept"] == kept
    with pytest.raises(store.Conflict):  # the form was loaded before this change
        store.save(m, hist, MACHINES, store.sha(MACHINES), "bob", "x")
    assert [v.user for v in store.history(hist)] == ["alice"]
    with pytest.raises(FileNotFoundError):
        store.load_version(hist, "../machines.toml")


def test_access_form_changes_only_what_differs(files):
    text = files["m"].read_text()
    rows = {e["name"]: e for e in forms_access.entries(text, ["dev"])}
    assert rows["config-admin"]["roles"] == {"members": ["group:admins"]}
    assert rows["dev"]["roles"] == {"viewer": [], "triager": [], "admin": []}
    form = {
        "access.config-admin.members": "group:admins\n",  # unchanged: comment kept
        "access.dev.triager": "group:dev\n group:dev \n\nalice@github",
    }
    new = forms_access.apply(text, ["dev"], form)
    assert "# hosts we run" in new and "# the operators" in new and "[hosts.web1]" in new
    assert re.search(r'\[access\.dev\]\ntriager = \["group:dev", "alice@github"\]', new)
    assert store.check(new, files["inv"]) == ""
    # only submitted fields change: config-admin isn't in this post, so it stays
    gone = forms_access.apply(new, ["dev"], {"access.dev.triager": ""})
    assert "[access.dev]" not in gone and "[access.config-admin]" in gone
    assert forms_access.apply(new, ["dev"], {}) == new


def make_client(files: dict[str, Path], monkeypatch: pytest.MonkeyPatch, groups: list[str]) -> Any:
    env = {
        "VULNFLOW_OIDC_ISSUER": "https://idp.example.ts.net",
        "VULNFLOW_WEB_URL": "https://vf.example.ts.net",
        "VULNFLOW_WEB_OIDC_SECRET": secrets.token_hex(32),
        "VULNFLOW_WEB_SESSION_KEY": secrets.token_hex(32),
        "VULNFLOW_MACHINES": str(files["m"]),
        "VULNFLOW_INVENTORY": str(files["inv"]),
        "VULNFLOW_CONFIG_HISTORY": str(files["hist"]),
    }
    app = create_app(env)
    app.config["TESTING"] = True
    client = app.extensions["authlib.integrations.flask_client"].tsidp
    monkeypatch.setattr(client, "authorize_access_token", lambda: {"access_token": "t"})
    monkeypatch.setattr(
        client, "userinfo", lambda token: {"sub": "1", "username": "alice", "groups": groups}
    )
    c = app.test_client()
    c.get("/auth/callback")
    c.get("/")  # creates the session's CSRF token
    return c


def csrf(c: Any) -> str:
    with c.session_transaction() as s:
        return str(s["csrf"])


def test_viewers_cannot_edit(files, monkeypatch):
    c = make_client(files, monkeypatch, ["vulnflow-soc"])
    assert c.get("/config").status_code == 200
    assert b"Edit roles" not in c.get("/config").data
    assert c.get("/config/access").status_code == 403
    r = c.post("/config/save", data={"csrf": csrf(c), "new": "", "base": "", "what": "x"})
    assert r.status_code == 403 and files["m"].read_text() == MACHINES


def test_edit_preview_save_and_restore(files, monkeypatch):
    c = make_client(files, monkeypatch, ["vulnflow-config-admin"])
    assert c.get("/config/access").status_code == 200
    form = {
        "csrf": csrf(c),
        "access.config-admin.members": "group:admins",
        "access.dev.viewer": "group:dev",
    }
    page = c.post("/config/access/preview", data=form)
    assert page.status_code == 200 and b"+[access.dev]" in page.data
    assert b"vulnflow-dev-viewer" in page.data  # the grants the tailnet policy needs
    new = forms_access.apply(MACHINES, ["dev"], form)
    save = {"csrf": csrf(c), "new": new, "base": store.sha(MACHINES), "what": "[access.*]"}
    assert c.post("/config/save", data=save).status_code == 200
    assert files["m"].read_text() == new
    assert c.post("/config/save", data=save).status_code == 409  # stale base
    bad = {**save, "base": store.sha(new), "new": new + '[access.nope]\nviewer = ["group:x"]\n'}
    assert c.post("/config/save", data=bad).status_code == 400 and files["m"].read_text() == new
    (v,) = store.history(files["hist"])
    hist = c.get("/config/history")
    assert v.name.encode() in hist.data and b"[access.*]" in hist.data
    assert b"Restore this version" in c.get(f"/config/history/{v.name}").data
    undo = {"csrf": csrf(c), "new": MACHINES, "base": store.sha(new), "what": f"restore {v.name}"}
    assert c.post("/config/save", data=undo).status_code == 200 and files["m"].read_text() == MACHINES
    assert c.post("/config/save", data={**undo, "csrf": "wrong"}).status_code == 400
