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
  VULNFLOW_TRIAGE_QUEUE      decisions from /triage, applied by dt2dojo (triage_view.py)
  VULNFLOW_FIXES_FILE        the fixes every dt2dojo round writes, read-only (fixes_view.py)
  VULNFLOW_PQC_FILE          the post-quantum inventory dt2dojo writes, read-only (/pqc)
Without the OIDC settings the page shows only the service links, as before.
"""

from __future__ import annotations

import hmac
import os
import secrets
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

from authlib.integrations.base_client.errors import OAuthError
from authlib.integrations.flask_client import OAuth
from flask import Flask, abort, redirect, render_template, request, session, url_for

from vulnflow_web import (
    checks,
    fixes_view,
    forms_access,
    forms_chat,
    forms_machines,
    forms_triage,
    store,
    triage_view,
)

CLIENT_ID = "vulnflow-web"
CLAIM_PREFIX = "vulnflow-"
CONFIG_ADMIN = "vulnflow-config-admin"
CALLBACK = "/auth/callback"
EXTRA_CSS = """
header { display: flex; justify-content: space-between; align-items: baseline; gap: 1rem; }
header form, header .who { margin: 0; font-size: 13px; color: var(--muted); }
header a.queued { display: inline; padding: 0; border: 0; background: none; font-size: 13px;
  color: var(--muted); white-space: nowrap; }
header a.queued.waiting { color: #b7791f; }
header .right { display: flex; gap: .75rem; align-items: baseline; flex-wrap: wrap;
  justify-content: flex-end; }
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
a.inline { display: inline; padding: 0; border: 0; background: none; color: var(--accent); }
ul.findings { grid-template-columns: 1fr; gap: .5rem; }
ul.findings strong { font-size: 1rem; }
ul.plain { display: block; list-style: disc; padding-left: 1.2rem; }
.card { display: flex; flex-direction: column; gap: .2rem; padding: 1rem; background: var(--card);
  border: 1px solid var(--line); border-radius: 8px; }
.text { color: var(--fg); overflow-wrap: anywhere; }
.badge { display: inline-block; font-size: 12px; line-height: 1.5; padding: 0 .4rem;
  margin-right: .3rem; border: 1px solid var(--line); border-radius: 4px; color: var(--muted); }
.badge.p1, .badge.kev, .badge.refused, .badge.expired { color: #c53030; border-color: #c53030; }
.badge.p2, .badge.queued, .badge.kept { color: #b7791f; border-color: #b7791f; }
.badge.written, .badge.already { color: #1f8a4c; border-color: #1f8a4c; }
.filters { display: flex; flex-wrap: wrap; gap: .5rem; margin: 0 0 1rem; }
.filters input, .filters select, .filters button { font-size: 16px; padding: .35rem .5rem; }
.filters input { flex: 1 1 12rem; }
.decide label { display: block; margin: .8rem 0 .25rem; font-size: 14px; }
.decide label.choice { display: flex; gap: .5rem; align-items: flex-start; margin: .4rem 0;
  font-size: 16px; color: var(--fg); }
.decide label.choice input { flex: none; margin: .3rem 0 0; }
.decide select, .decide textarea, .decide input[type=date] { width: 100%; box-sizing: border-box;
  font-size: 16px; padding: .45rem; }
.decide button { width: 100%; font-size: 17px; padding: .75rem; margin: 1rem 0; }
.pager { margin-top: 1rem; }
.decide p.also { margin: 1rem 0 .25rem; font-size: 14px; }
"""


PQC_ROWS_MAX = 300  # rows on /pqc; the rest are counted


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
    queue_env = env.get("VULNFLOW_TRIAGE_QUEUE", "")
    queue = Path(queue_env) if queue_env else None  # decisions from /triage (#198)
    fixes_env = env.get("VULNFLOW_FIXES_FILE", "")
    fixes_file = Path(fixes_env) if fixes_env else None  # written by dt2dojo (#216)
    pqc_env = env.get("VULNFLOW_PQC_FILE", "")
    pqc_file = Path(pqc_env) if pqc_env else None  # written by dt2dojo (#226)
    findings = (
        triage_view.FindingsCache(triage_view.loader(dt, inventory, machines))
        if dt is not None
        else None
    )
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

        def queued_count() -> int:
            """Decisions waiting for dt2dojo in the teams the user can see (#198)."""
            u = user()
            if u is None or queue is None:
                return 0
            visible, _ = roles(u)
            return sum(1 for s in queue_statuses() if not s.outcome and s.request.team in visible)

        return {
            "user": user(),
            "sso": sso,
            "csrf_token": csrf_token,
            "css": _CSS + EXTRA_CSS,
            "queue_on": queue is not None,
            "queued_count": queued_count,
        }

    @app.get("/")
    def index() -> Any:
        from vulnflow.__main__ import _start_page_services
        from vulnflow.web import browser_url

        cards = [
            {"name": s.name, "url": browser_url(s.url), "description": s.description, "login": s.login}
            for s in _start_page_services()
        ]
        cards = [c for c in cards if c["url"]]
        if sso and findings is not None:  # #198: first, it is what a phone comes here for
            cards.insert(
                0,
                {
                    "name": "Triage",
                    "url": "/triage",
                    "description": "Open findings, most urgent first; decide from a phone",
                    "login": "",
                },
            )
        if sso and fixes_file is not None:
            cards.insert(
                1 if findings is not None else 0,
                {
                    "name": "Fixes",
                    "url": "/fixes",
                    "description": "What to update, and how many findings each change closes",
                    "login": "",
                },
            )
        if sso and pqc_file is not None:
            cards.append(
                {
                    "name": "Post-quantum",
                    "url": "/pqc",
                    "description": "Key exchange and keys still classical, most exposed first",
                    "login": "",
                }
            )
        return render_template("index.html", cards=cards)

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

    # ---- triage from a phone (#198): read with the read-only key, decisions queued
    def roles(u: dict[str, Any]) -> tuple[set[str], set[str]]:
        """(teams the user may see, teams the user may triage)."""
        from vulnflow.triagequeue import allowed_teams, visible_teams

        names = team_names()
        groups = [str(g) for g in u.get("groups") or []]
        return visible_teams(groups, names), allowed_teams(groups, names)

    def queue_statuses() -> list[Any]:
        from vulnflow.triagequeue import load

        return load(queue) if queue is not None else []

    def triage_page_url(**kw: Any) -> str:
        args = {k: v for k, v in kw.items() if v not in ("", 0, None)}
        return url_for("triage_list", **args)

    @app.get("/triage")
    def triage_list() -> Any:
        from vulnflow.findrows import filter_rows

        u = need_role()
        if findings is None:
            return render_template("findings.html", available=False)
        visible, _ = roles(u)
        q = request.args.get("q", "").strip()[:100]
        team = request.args.get("team", "")
        team = team if team in visible else ""
        tier = request.args.get("tier", "0")
        tier_n = int(tier) if tier in ("0", "1", "2", "3") else 0
        page = request.args.get("page", "1")
        page_n = max(int(page), 1) if page.isdigit() else 1
        # hide findings with a decision waiting for dt2dojo; remembered in the session
        if request.args.get("hq") in ("0", "1"):
            session["hide_queued"] = request.args["hq"] == "1"
        hide_queued = bool(session.get("hide_queued"))
        loaded = findings.get(reload=request.args.get("reload") == "1")
        pending = {s.request.key for s in queue_statuses() if not s.outcome}
        rows = [r for r in filter_rows(loaded.rows, team, "", q, tier_n) if r.team in visible]
        n_queued = sum(1 for r in rows if r.key in pending)
        if hide_queued:
            rows = [r for r in rows if r.key not in pending]
        first = (page_n - 1) * triage_view.PAGE
        shown = rows[first : first + triage_view.PAGE]
        here = {"q": q, "team": team, "tier": tier_n}
        age = int(time.time() - loaded.at) if loaded.at else 0
        return render_template(
            "findings.html",
            available=True,
            loaded=loaded,
            rows=shown,
            total=len(rows),
            first=first + 1,
            pending=pending,
            teams=sorted(visible),
            tiers=[(0, "all tiers"), (1, "P1"), (2, "P1-P2"), (3, "P1-P3")],
            q=q,
            team=team,
            tier=tier_n,
            age=f"{age // 60} min" if age >= 60 else f"{age} s",
            queued=request.args.get("queued", "")[:40],
            finding_url=triage_view.finding_url,
            reload_url=triage_page_url(**here, reload=1),
            hide_queued=hide_queued,
            n_queued=n_queued,
            toggle_url=triage_page_url(**here, hq="0" if hide_queued else "1"),
            prev_url=triage_page_url(**here, page=page_n - 1) if page_n > 1 else "",
            next_url=triage_page_url(**here, page=page_n + 1)
            if first + triage_view.PAGE < len(rows)
            else "",
        )

    def finding_page(
        u: dict[str, Any],
        key: tuple[str, str, str],
        form: dict[str, str],
        errors: list[str],
        also: list[str] | None = None,
    ) -> Any:
        from datetime import date, timedelta

        from vulnflow.findrows import JUSTIFICATIONS
        from vulnflow.triagequeue import MAX_REVIEW_DAYS

        if findings is None:
            abort(404)
        visible, deciders = roles(u)
        r = findings.find(key)
        if r is None or r.team not in visible:
            return render_template(
                "message.html",
                error="Not an open finding you can see (fixed or triaged since? reload the list).",
            ), 404
        today = date.today()
        loaded = findings.get()
        return render_template(
            "finding.html",
            r=r,
            links=triage_view.links(r, env),
            queued=[s for s in queue_statuses() if not s.outcome and s.request.key == r.key],
            can_decide=queue is not None and r.team in deciders,
            queue=queue is not None,
            others=triage_view.other_groups(loaded.rows, r, deciders),
            choices=list(triage_view.CHOICE_LABELS.items()),
            justifications=JUSTIFICATIONS,
            form={"review_by": triage_view.default_review(today), **form},
            errors=errors,
            also=also or [],
            today=(today + timedelta(days=1)).isoformat(),
            max_review=(today + timedelta(days=MAX_REVIEW_DAYS)).isoformat(),
        ), (400 if errors else 200)

    @app.get("/triage/finding")
    def triage_finding() -> Any:
        u = need_role()
        return finding_page(u, triage_view.parse_key(request.args), {}, [])

    @app.post("/triage/decide")
    def triage_decide() -> Any:
        from datetime import date

        from vulnflow import triagequeue as tq

        u = need_role()
        key = triage_view.parse_key(request.form)
        form = {
            k: request.form.get(k, "").strip()
            for k in ("decision", "justification", "reason", "review_by")
        }
        also = [k for k in request.form.getlist("also") if k in (*triage_view.KINDS, "")]
        if findings is None or queue is None:
            abort(404)
        _, deciders = roles(u)
        r = findings.find(key)
        if r is None:
            return finding_page(u, key, form, [])  # gone since: the page says so
        if r.team not in deciders:
            abort(403, "deciding needs a triager or admin role for the finding's team")
        state, response = triage_view.CHOICES.get(form["decision"], ("", ""))
        if not state:
            return finding_page(u, key, form, ["choose a decision"], also)
        justification = form["justification"] if state == "NOT_AFFECTED" else ""
        targets = [r]
        for g in triage_view.other_groups(findings.get().rows, r, deciders):
            if g.kind in also:
                targets += g.rows
        waiting = {s.request.key for s in queue_statuses() if not s.outcome}
        reqs = [
            tq.Request(
                id=tq.new_id(),
                at=tq.now_iso(),
                user=str(u.get("name", "")),
                groups=[str(g) for g in u.get("groups") or []],
                team=x.team,
                project=x.project,
                project_version=x.project_version,
                project_uuid=x.project_uuid,
                component=x.component,
                version=x.version,
                component_uuid=x.component_uuid,
                vuln_id=x.vuln_id,
                vuln_uuid=x.vuln_uuid,
                state=state,
                reason=" ".join(form["reason"].split()),
                justification=justification,
                response=response,
                review_by=form["review_by"],
            )
            for x in targets
            if x.key not in waiting
        ]
        if not reqs:
            return finding_page(u, key, form, ["already queued; wait for the next dt2dojo round"], also)
        problems = tq.problems(reqs[0], team_names(), date.today())
        if problems:
            return finding_page(u, key, form, problems, also)
        for req in reqs:
            if tq.problems(req, team_names(), date.today()):  # another team's: not queued
                continue
            tq.submit(queue, req)
        return redirect(url_for("triage_requests", new=len(reqs)))

    @app.get("/triage/requests")
    def triage_requests() -> Any:
        u = need_role()
        visible, _ = roles(u)
        statuses = [s for s in queue_statuses() if s.request.team in visible]
        new = request.args.get("new", "")
        return render_template(
            "requests.html",
            statuses=list(reversed(statuses))[:100],
            new=new if new.isdigit() else "",
        )

    @app.get("/fixes")
    def fixes() -> Any:
        from vulnflow.fixfile import read

        u = need_role()
        if fixes_file is None:
            return render_template("fixes.html", available=False)
        visible, _ = roles(u)
        team = request.args.get("team", "")
        team = team if team in visible else ""
        doc, problem = read(fixes_file)
        return render_template(
            "fixes.html",
            available=True,
            problem=problem,
            v=(
                fixes_view.build(
                    doc, visible, team, tools=fixes_view.Tools.from_env(env, triage=findings is not None)
                )
                if doc is not None
                else None
            ),
            teams=sorted(visible),
            team=team,
            stale_hours=fixes_view.STALE_HOURS,
        )

    @app.get("/pqc")
    def pqc() -> Any:
        from vulnflow import pqcfile
        from vulnflow.opencbom import FORMAT as DEPENDENCIES_FORMAT
        from vulnflow.opencbom import pq_label, short, versions_label
        from vulnflow.pqc import attention_from_json

        u = need_role()
        if pqc_file is None:
            return render_template("pqc.html", available=False)
        visible, _ = roles(u)
        team = request.args.get("team", "")
        team = team if team in visible else ""
        teams = {team} if team else set(visible)
        doc, problem = pqcfile.read(pqc_file)
        rows = attention_from_json(doc, teams) if doc is not None else []
        libraries = [
            x
            for x in (doc or {}).get("libraries") or []
            if isinstance(x, dict) and x.get("team") in teams
        ]
        age = pqcfile.age_hours(doc) if doc is not None else None
        deps = (doc or {}).get("dependencies")  # only with VULNFLOW_OPENCBOM=1
        if deps and deps.get("format") != DEPENDENCIES_FORMAT:
            deps = None  # an older vulnflow's: dt2dojo's next round rewrites it
        packages = [
            {
                "team": p["team"],
                "package": p["package"],
                "versions": versions_label(p["versions"]),
                "exposure": p["exposure"],
                "vulnerable": short(p["vulnerable"]),
                "pq": pq_label(p["pq"], p["without_pq"]),
                "projects": len(p["projects"]),
            }
            for p in (deps or {}).get("packages") or []
            if p["team"] in teams
        ]
        return render_template(
            "pqc.html",
            available=True,
            deps=deps,
            packages=packages[:PQC_ROWS_MAX],
            more_packages=max(0, len(packages) - PQC_ROWS_MAX),
            problem=problem,
            at=(doc or {}).get("at", ""),
            age_hours=age,
            stale=age is not None and age > pqcfile.STALE_HOURS,
            rows=rows[:PQC_ROWS_MAX],
            more=max(0, len(rows) - PQC_ROWS_MAX),
            libraries=libraries,
            teams=sorted(visible),
            team=team,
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
