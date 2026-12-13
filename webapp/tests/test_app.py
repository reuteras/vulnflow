"""vulnflow_web with Flask's test client; tsidp replaced by stubs (no network)."""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any

import pytest
from authlib.integrations.base_client.errors import OAuthError

from vulnflow_web import create_app, read_config, vulnflow_groups

ROOT = Path(__file__).resolve().parents[2]
TEAMS = '[teams.dev]\nname = "Development"\nchat_mention = ""\n'


def make_app(tmp_path: Path, **extra: str) -> Any:
    (tmp_path / "inventory.toml").write_text(TEAMS)
    (tmp_path / "machines.toml").write_text('[access.config-admin]\nmembers = ["group:x"]\n')
    env = {
        "VULNFLOW_OIDC_ISSUER": "https://idp.example.ts.net",
        "VULNFLOW_WEB_URL": "https://vf.example.ts.net",
        "VULNFLOW_WEB_OIDC_SECRET": secrets.token_hex(32),
        "VULNFLOW_WEB_SESSION_KEY": secrets.token_hex(32),
        "VULNFLOW_MACHINES": str(tmp_path / "machines.toml"),
        "VULNFLOW_INVENTORY": str(tmp_path / "inventory.toml"),
        **extra,
    }
    app = create_app(env)
    app.config["TESTING"] = True
    return app


def stub_tsidp(app: Any, monkeypatch: pytest.MonkeyPatch, userinfo: dict | Exception) -> None:
    client = app.extensions["authlib.integrations.flask_client"].tsidp

    def token() -> dict:
        if isinstance(userinfo, Exception):
            raise userinfo
        return {"access_token": "t"}

    monkeypatch.setattr(client, "authorize_access_token", token)
    monkeypatch.setattr(client, "userinfo", lambda token: userinfo)


def test_groups_claim():
    assert vulnflow_groups({"groups": ["vulnflow-admin", "x", "vulnflow-soc"]}) == [
        "vulnflow-admin",
        "vulnflow-soc",
    ]
    assert vulnflow_groups({"groups": "[vulnflow-dev-viewer, other]"}) == ["vulnflow-dev-viewer"]
    assert vulnflow_groups({}) == []


def test_start_page_without_login(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENCVE_URL", "https://vf.example.ts.net:8480")
    c = make_app(tmp_path).test_client()
    r = c.get("/")
    assert r.status_code == 200 and b'href="https://vf.example.ts.net:8480"' in r.data
    assert b"Log in with Tailscale" in r.data and b"/config" not in r.data
    csp = r.headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp and "script-src" not in csp
    assert r.headers["Cache-Control"] == "no-store"
    assert c.get("/config").headers["Location"].endswith("/login")


def test_login_with_a_role_shows_the_config(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    stub_tsidp(app, monkeypatch, {"sub": "1", "username": "alice", "groups": ["vulnflow-config-admin"]})
    c = app.test_client()
    r = c.get("/auth/callback")
    assert r.status_code == 302
    cookie = r.headers["Set-Cookie"]
    assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Lax" in cookie
    page = c.get("/config")
    assert page.status_code == 200 and b"Valid" in page.data and b"access.config-admin" in page.data
    assert b"alice" in page.data


def test_login_without_a_role_or_failed_is_refused(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    stub_tsidp(app, monkeypatch, {"sub": "1", "groups": ["other-app"]})
    c = app.test_client()
    assert c.get("/auth/callback").status_code == 403
    assert c.get("/config").status_code == 302  # still not logged in
    stub_tsidp(app, monkeypatch, OAuthError(error="mismatching_state"))
    r = c.get("/auth/callback")
    assert r.status_code == 400 and b"mismatching_state" in r.data


def test_logout_needs_the_csrf_token(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    stub_tsidp(app, monkeypatch, {"sub": "1", "groups": ["vulnflow-soc"]})
    c = app.test_client()
    c.get("/auth/callback")
    assert c.post("/logout").status_code == 400
    c.get("/")  # renders the logout form, which creates the session's token
    with c.session_transaction() as s:
        token = s["csrf"]
    assert c.post("/logout", data={"csrf": "wrong"}).status_code == 400
    assert c.post("/logout", data={"csrf": token}).status_code == 302
    assert c.get("/config").status_code == 302


def test_without_sso_settings_only_links(tmp_path):
    c = make_app(tmp_path, VULNFLOW_WEB_OIDC_SECRET="").test_client()
    assert b"Log in" not in c.get("/").data
    assert c.get("/login").status_code == 404 and c.get("/config").status_code == 404


def test_read_config_reports_vulnflows_error(tmp_path):
    (tmp_path / "inventory.toml").write_text(TEAMS)
    m = tmp_path / "machines.toml"
    m.write_text('[access.nope]\nviewer = ["group:x"]\n')
    out = read_config(m, tmp_path / "inventory.toml")
    assert "not a team" in out["error"] and out["text"].startswith("[access.nope]")
    m.write_text('[access.config-admin]\nmembers = ["group:x"]\n')
    assert read_config(m, tmp_path / "inventory.toml")["summary"]["access roles"] == 1
