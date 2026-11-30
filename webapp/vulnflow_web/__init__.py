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
  VULNFLOW_MACHINES          machines.toml (writable: config-admins edit it, phase 2)
  VULNFLOW_INVENTORY         inventory.toml (mounted read-only)
  VULNFLOW_CONFIG_HISTORY    earlier versions and the audit log (store.py)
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

from vulnflow_web import checks, forms_access, forms_chat, forms_machines, forms_triage, store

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
fieldset { border: 1px solid var(--line); border-radius: 8px; margin: 0 0 1rem; padding: .5rem 1rem; }
label { display: inline-block; margin: .3rem 1rem .3rem 0; font-size: 13px; color: var(--muted); }
textarea { font: 12px ui-monospace, SFMono-Regular, Menlo, monospace; }
form button { font: inherit; padding: .3rem .8rem; }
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


def access_grants(text: str, inventory: Path) -> str:
    """The tailnet policy grants the [access.*] in `text` needs (vulnflow access-policy)."""
    import tempfile

    from vulnflow.access import policy_snippet
    from vulnflow.config import load_inventory, load_machines

    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "machines.toml"
        f.write_text(text, encoding="utf-8")
        try:
            m = load_machines(f, load_inventory(inventory).teams)
        except SystemExit:
            return ""
    return policy_snippet(m.access)


def chat_warnings(text: str, inventory: Path) -> list[str]:
    """vulnflow's own warnings for the [chat.*] in `text` (with [subscriptions.*] merged into
    the inventory's teams, as the receiver does)."""
    import tempfile

    from vulnflow.config import add_subscriptions, chat_channel_warnings, load_inventory, load_machines

    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "machines.toml"
        f.write_text(text, encoding="utf-8")
        try:
            inv = load_inventory(inventory)
            m = load_machines(f, inv.teams)
        except SystemExit:
            return []
    add_subscriptions(inv, m)
    return chat_channel_warnings(m.chat_channels, inv.teams)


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
    history_dir = Path(env.get("VULNFLOW_CONFIG_HISTORY", "/app/history"))
    dt = checks.client(env)  # read-only DT key for the dry runs (phase 3), or None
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

    def need_role(admin: bool = False) -> dict[str, Any]:
        u = user()
        if u is None:
            abort(redirect(url_for("login")) if sso else 404)
        if admin and not u.get("config_admin"):
            abort(403, "editing needs the vulnflow-config-admin role")
        return u

    def team_names() -> list[str]:
        from vulnflow.config import load_inventory

        return sorted(load_inventory(inventory).teams)

    def preview(new: str, what: str, extra: dict[str, Any] | None = None) -> Any:
        current = machines.read_text(encoding="utf-8")
        return render_template(
            "preview.html",
            what=what,
            diff=store.diff(current, new),
            error=store.check(new, inventory),
            new=new,
            base=store.sha(current),
            **(extra or {}),
        )

    @app.get("/config/access")
    def access_form() -> Any:
        need_role(admin=True)
        text = machines.read_text(encoding="utf-8")
        return render_template("access.html", entries=forms_access.entries(text, team_names()))

    @app.post("/config/access/preview")
    def access_preview() -> Any:
        need_role(admin=True)
        text = machines.read_text(encoding="utf-8")
        new = forms_access.apply(text, team_names(), request.form.to_dict())
        return preview(new, "[access.*]", {"grants": access_grants(new, inventory)})

    @app.get("/config/triage")
    def triage_form() -> Any:
        need_role(admin=True)
        text = machines.read_text(encoding="utf-8")
        return render_template(
            "triage.html", rules=forms_triage.rules(text), teams=team_names(), **forms_triage.choices()
        )

    @app.post("/config/triage/preview")
    def triage_preview() -> Any:
        need_role(admin=True)
        text = machines.read_text(encoding="utf-8")
        form: dict[str, Any] = request.form.to_dict()
        form["teams"] = request.form.getlist("teams")
        existing = {r["name"] for r in forms_triage.rules(text)}
        if form.get("new") and str(form.get("name", "")).strip() in existing:
            return render_template(
                "message.html", error="A rule with that name exists; edit it instead."
            ), 400
        new, what = forms_triage.apply(text, form, team_names())
        extra: dict[str, Any] = {}
        name = str(form.get("name", "")).strip()
        if dt is not None and form.get("action") != "delete" and not store.check(new, inventory):
            import tempfile

            with tempfile.TemporaryDirectory() as d:
                f = Path(d) / "machines.toml"
                f.write_text(new, encoding="utf-8")
                extra["dryrun"] = checks.triage(dt, f, inventory, only=name)
        return preview(new, what, extra)

    @app.get("/config/machines")
    def machines_form() -> Any:
        need_role(admin=True)
        text = machines.read_text(encoding="utf-8")
        return render_template(
            "machines.html",
            groups=forms_machines.groups(text),
            group_names=[g["name"] for g in forms_machines.groups(text)],
            hosts=forms_machines.hosts(text),
            **forms_machines.choices(team_names()),
        )

    @app.post("/config/machines/preview")
    def machines_preview() -> Any:
        need_role(admin=True)
        text = machines.read_text(encoding="utf-8")
        form: dict[str, Any] = request.form.to_dict()
        form["scans"] = request.form.getlist("scans")
        kind = form.get("form")
        names = {g["name"] for g in forms_machines.groups(text)} | {
            h["name"] for h in forms_machines.hosts(text)
        }
        if form.get("new") and str(form.get("name", "")).strip() in names:
            return render_template(
                "message.html", error="That name exists already; edit it instead."
            ), 400
        if kind == "group":
            new, what = forms_machines.apply_group(text, form)
        elif kind == "host":
            new, what = forms_machines.apply_host(text, form)
        else:
            abort(400)
        return preview(new, what, {"effects": "agents"})

    @app.get("/config/chat")
    def chat_form() -> Any:
        need_role(admin=True)
        text = machines.read_text(encoding="utf-8")
        return render_template(
            "chat.html",
            channels=forms_chat.channels(text),
            subscriptions=forms_chat.subscriptions(text, team_names()),
        )

    @app.post("/config/chat/preview")
    def chat_preview() -> Any:
        need_role(admin=True)
        text = machines.read_text(encoding="utf-8")
        form = request.form.to_dict()
        if form.get("form") == "channel":
            if form.get("new") and form.get("name", "").strip() in {
                c["name"] for c in forms_chat.channels(text)
            }:
                return render_template(
                    "message.html", error="That channel exists; edit it instead."
                ), 400
            new, what = forms_chat.apply_channel(text, form)
        elif form.get("form") == "subscriptions" and form.get("team") in team_names():
            new, what = forms_chat.apply_subscriptions(text, form)
        else:
            abort(400)
        return preview(new, what, {"effects": "chat", "warnings": chat_warnings(new, inventory)})

    @app.get("/config/checks")
    def config_checks() -> Any:
        need_role()
        run = request.args.get("run", "")
        result = None
        if dt is not None and run == "hosts":
            result = checks.stale_hosts(dt, machines, inventory)
        elif dt is not None and run == "triage":
            result = checks.triage(dt, machines, inventory)
        elif dt is not None and run == "subscriptions":
            result = checks.suggestions(dt, machines, inventory)
        return render_template("checks.html", result=result, available=dt is not None)

    @app.post("/config/save")
    def save() -> Any:
        u = need_role(admin=True)
        new, base, what = (request.form.get(k, "") for k in ("new", "base", "what"))
        error = store.check(new, inventory)
        if error:
            return render_template("message.html", error=f"Not saved: {error}"), 400
        try:
            kept = store.save(machines, history_dir, new, base, u["name"], what[:80])
        except store.Conflict as e:
            return render_template("message.html", error=str(e)), 409
        return render_template("message.html", saved=what, kept=kept)

    @app.get("/config/history")
    def history() -> Any:
        need_role()
        return render_template(
            "history.html", versions=store.history(history_dir), audit=store.audit(history_dir)
        )

    @app.get("/config/history/<name>")
    def history_version(name: str) -> Any:
        need_role()
        try:
            old = store.load_version(history_dir, name)
        except (FileNotFoundError, OSError):
            abort(404)
        current = machines.read_text(encoding="utf-8")
        return render_template(
            "version.html", name=name, diff=store.diff(current, old), base=store.sha(current), old=old
        )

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
