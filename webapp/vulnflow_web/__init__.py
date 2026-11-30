"""vulnflow's start page with tsidp login and the config view (#140, phase 1).

Runs in its own container (deploy/web/Dockerfile, gunicorn), published on 127.0.0.1 and,
with VULNFLOW_TS_HOST, on https://<host> by `tailscale serve`. People log in through tsidp
(the tailnet login as OpenID Connect, #143): Authlib does the authorization code flow
(PKCE S256, state, nonce, ID token signature against tsidp's JWKS), then the userinfo
endpoint gives the `groups` claim. Roles come from vulnflow's [access.*] (claim values
vulnflow-*): any of them may view the configuration, vulnflow-config-admin may edit it
(later phase). Being on the tailnet is not authorisation, and tailscale serve's identity
headers are never trusted (any local process can reach the 127.0.0.1 port and set them).

Session: Flask's signed cookie (Secure, HttpOnly, SameSite=Lax, 8 hours) with the claims
from the login; a removed role takes effect at the next login at the latest. Every POST
needs the session's CSRF token. No scripts; a strict Content-Security-Policy.

Settings (environment, from the compose file; never the whole .env):
  VULNFLOW_WEB_URL           https://<host> as the browser sees it (redirect URI base)
  VULNFLOW_OIDC_ISSUER       tsidp, https://idp.<tailnet>.ts.net
  VULNFLOW_WEB_OIDC_SECRET   this app's client secret at tsidp (client id vulnflow-web)
  VULNFLOW_WEB_SESSION_KEY   the session cookie's signing key
  VULNFLOW_MACHINES          machines.toml (mounted read-only)
  VULNFLOW_INVENTORY         inventory.toml (mounted read-only)
Without the OIDC settings the page shows only the service links, as before.
"""

from __future__ import annotations

import hmac
import os
import secrets
from datetime import timedelta
from pathlib import Path
from typing import Any

from authlib.integrations.base_client.errors import OAuthError
from authlib.integrations.flask_client import OAuth
from flask import Flask, abort, redirect, render_template, request, session, url_for

CLIENT_ID = "vulnflow-web"
CLAIM_PREFIX = "vulnflow-"
CONFIG_ADMIN = "vulnflow-config-admin"
CALLBACK = "/auth/callback"
EXTRA_CSS = """
header { display: flex; justify-content: space-between; align-items: baseline; gap: 1rem; }
header form, header .who { margin: 0; font-size: 13px; color: var(--muted); }
header button, header .btn { font: inherit; color: var(--accent); background: none;
  border: 1px solid var(--line); border-radius: 6px; padding: .2rem .6rem; cursor: pointer; }
nav { margin: 0 0 1.5rem; } nav a { display: inline; padding: 0; border: 0; background: none;
  color: var(--accent); }
pre { background: var(--card); border: 1px solid var(--line); border-radius: 8px;
  padding: 1rem; overflow-x: auto; font: 12px/1.45 ui-monospace, SFMono-Regular, Menlo, monospace; }
.ok { color: #1f8a4c; } .err { color: #c53030; white-space: pre-wrap; }
dl { display: grid; grid-template-columns: max-content auto; gap: .2rem 1rem; }
"""


def security_headers(resp: Any, issuer: str) -> Any:
    # no scripts or outside resources; forms only to this app (logout) and tsidp (login
    # redirects are links, but keep the IdP allowed for allauth-style POST forms later)
    form_action = "'self'" + (f" {issuer}" if issuer else "")
    resp.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; "
        f"form-action {form_action}; frame-ancestors 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def vulnflow_groups(userinfo: dict[str, Any]) -> list[str]:
    """vulnflow's values of the groups claim (a list, or a comma-separated string)."""
    raw = userinfo.get("groups")
    if isinstance(raw, str):
        raw = raw.strip("[]").split(",")
    values = raw if isinstance(raw, list) else []
    return sorted({str(v).strip() for v in values if str(v).strip().startswith(CLAIM_PREFIX)})


def read_config(machines: Path, inventory: Path) -> dict[str, Any]:
    """machines.toml as text, and whether vulnflow's own (strict) loader accepts it."""
    from vulnflow.config import load_inventory, load_machines

    out: dict[str, Any] = {"path": str(machines), "text": "", "error": "", "summary": {}}
    try:
        out["text"] = machines.read_text(encoding="utf-8")
    except OSError as e:
        out["error"] = f"cannot read {machines}: {e.strerror}"
        return out
    try:
        inv = load_inventory(inventory)
        m = load_machines(machines, inv.teams)
    except SystemExit as e:  # vulnflow's loaders report a bad file this way
        out["error"] = str(e)
        return out
    out["summary"] = {
        "hosts": len(m.hosts),
        "groups": len(m.groups),
        "code": len(m.code),
        "github": len(m.github),
        "chat channels": len(m.chat_channels),
        "triage rules": len(m.triage_rules),
        "access roles": len(m.access),
    }
    return out


def create_app(env: dict[str, str] | None = None) -> Flask:
    env = dict(os.environ if env is None else env)
    app = Flask(__name__)
    issuer = env.get("VULNFLOW_OIDC_ISSUER", "").rstrip("/")
    web_url = env.get("VULNFLOW_WEB_URL", "").rstrip("/")
    secret = env.get("VULNFLOW_WEB_OIDC_SECRET", "")
    session_key = env.get("VULNFLOW_WEB_SESSION_KEY", "")
    sso = bool(issuer and web_url.startswith("https://") and secret and len(session_key) >= 32)
    app.config.update(
        SECRET_KEY=session_key or secrets.token_hex(32),
        SESSION_COOKIE_NAME="vulnflow_web_session",  # cookies don't separate by port
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        MAX_CONTENT_LENGTH=1024 * 1024,
    )
    machines = Path(env.get("VULNFLOW_MACHINES", "/app/machines.toml"))
    inventory = Path(env.get("VULNFLOW_INVENTORY", "/app/inventory/inventory.toml"))
    oauth = OAuth(app)
    if sso:
        oauth.register(
            "tsidp",
            client_id=CLIENT_ID,
            client_secret=secret,
            server_metadata_url=f"{issuer}/.well-known/openid-configuration",
            client_kwargs={"scope": "openid profile email", "code_challenge_method": "S256"},
        )

    def user() -> dict[str, Any] | None:
        u = session.get("user")
        return u if isinstance(u, dict) else None

    def csrf_token() -> str:
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return str(session["csrf"])

    @app.before_request
    def check_csrf() -> None:
        if request.method == "POST":
            sent = request.form.get("csrf", "")
            if not sent or not hmac.compare_digest(sent, str(session.get("csrf", ""))):
                abort(400, "missing or wrong CSRF token")

    @app.after_request
    def headers(resp: Any) -> Any:
        return security_headers(resp, issuer)

    @app.context_processor
    def template_globals() -> dict[str, Any]:
        from vulnflow.web import _CSS

        return {"user": user(), "sso": sso, "csrf_token": csrf_token, "css": _CSS + EXTRA_CSS}

    @app.get("/")
    def index() -> Any:
        from vulnflow.__main__ import _start_page_services
        from vulnflow.web import browser_url

        cards = [
            {"name": s.name, "url": browser_url(s.url), "description": s.description, "login": s.login}
            for s in _start_page_services()
        ]
        return render_template("index.html", cards=[c for c in cards if c["url"]])

    @app.get("/healthz")
    def healthz() -> Any:
        return {"status": "ok"}

    @app.get("/login")
    def login() -> Any:
        if not sso:
            abort(404)
        return oauth.tsidp.authorize_redirect(web_url + CALLBACK)

    @app.get(CALLBACK)
    def callback() -> Any:
        if not sso:
            abort(404)
        try:
            token = oauth.tsidp.authorize_access_token()  # checks state, nonce, ID token
            info = oauth.tsidp.userinfo(token=token)  # groups: includeInUserInfo
        except OAuthError as e:
            session.clear()
            return render_template("denied.html", reason=e.error or "login failed"), 400
        groups = vulnflow_groups(dict(info))
        if not groups:
            session.clear()
            return render_template("denied.html", reason="no vulnflow role"), 403
        session.clear()
        session.permanent = True
        session["user"] = {
            "name": str(info.get("username") or info.get("email") or info.get("sub")),
            "groups": groups,
            "config_admin": CONFIG_ADMIN in groups,
        }
        return redirect(url_for("index"))

    @app.post("/logout")
    def logout() -> Any:
        session.clear()
        return redirect(url_for("index"))

    @app.get("/config")
    def config() -> Any:
        if user() is None:
            return redirect(url_for("login")) if sso else abort(404)
        return render_template("config.html", config=read_config(machines, inventory))

    return app
