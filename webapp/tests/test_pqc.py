"""#226: the start page's post-quantum view, from the file dt2dojo writes (no DT)."""

from __future__ import annotations

import json
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from vulnflow_web import create_app

TEAMS = '[teams.ops]\nname = "Ops"\nchat_mention = ""\n[teams.dev]\nname = "Dev"\nchat_mention = ""\n'


def doc(at: datetime) -> dict[str, Any]:
    return {
        "format": 1,
        "at": at.isoformat(timespec="seconds"),
        "libraries": [
            {"team": "ops", "library": "openssl", "ready": 2, "not_yet": 1, "unknown": 0},
            {"team": "dev", "library": "go", "ready": 0, "not_yet": 3, "unknown": 0},
        ],
        "hosts": [
            {
                "team": "ops",
                "project": "host:edge1",
                "exposure": "internet",
                "sshd": True,
                "kex": "curve25519-sha256",
                "ssh_pq": False,
                "client": False,
                "tls": [{"port": "443", "group": "X25519MLKEM768", "pq": "yes"}],
                "certs": [
                    {"algorithm": "EC", "size": "P-256", "location": "/etc/tls/a.pem", "pq": False}
                ],
            }
        ],
        "code": [
            {
                "team": "dev",
                "project": "code:app",
                "exposure": "",
                "algorithms": [{"name": "rsa", "class": "vulnerable"}],
            }
        ],
        "devices": [],
        "errors": [],
    }


def make(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, groups: list[str], pqc: str | None) -> Any:
    (tmp_path / "inventory.toml").write_text(TEAMS)
    (tmp_path / "machines.toml").write_text("")
    env = {
        "VULNFLOW_OIDC_ISSUER": "https://idp.example.ts.net",
        "VULNFLOW_WEB_URL": "https://vf.example.ts.net",
        "VULNFLOW_WEB_OIDC_SECRET": secrets.token_hex(32),
        "VULNFLOW_WEB_SESSION_KEY": secrets.token_hex(32),
        "VULNFLOW_MACHINES": str(tmp_path / "machines.toml"),
        "VULNFLOW_INVENTORY": str(tmp_path / "inventory.toml"),
    }
    if pqc is not None:
        f = tmp_path / "pqc.json"
        f.write_text(pqc)
        env["VULNFLOW_PQC_FILE"] = str(f)
    app = create_app(env)
    app.config["TESTING"] = True
    oidc = app.extensions["authlib.integrations.flask_client"].tsidp
    monkeypatch.setattr(oidc, "authorize_access_token", lambda: {"access_token": "t"})
    monkeypatch.setattr(oidc, "userinfo", lambda token: {"sub": "1", "username": "a", "groups": groups})
    c = app.test_client()
    c.get("/auth/callback")
    return c


def test_page_lists_the_teams_inventory_most_exposed_first(tmp_path, monkeypatch):
    c = make(tmp_path, monkeypatch, ["vulnflow-ops-viewer"], json.dumps(doc(datetime.now(UTC))))
    assert b'href="/pqc"' in c.get("/").data
    page = c.get("/pqc").data.decode()
    assert "host:edge1" in page and "classical key exchange" in page and "port 443" in page
    assert page.index("curve25519-sha256") < page.index("port 443")  # classical first
    assert "code:app" not in page and "<td>go</td>" not in page  # dev's
    assert "<td>openssl</td><td>2</td><td>1</td>" in page and "is dt2dojo running?" not in page
    stale = json.dumps(doc(datetime.now(UTC) - timedelta(days=2)))
    old = make(tmp_path, monkeypatch, ["vulnflow-ops-viewer"], stale)
    assert "is dt2dojo running?" in old.get("/pqc").data.decode()


def test_page_lists_crypto_in_the_teams_dependencies(tmp_path, monkeypatch):
    d = doc(datetime.now(UTC))
    c = make(tmp_path, monkeypatch, ["vulnflow-ops-viewer"], json.dumps(d))
    assert "Crypto in dependencies" not in c.get("/pqc").data.decode()  # VULNFLOW_OPENCBOM off
    row = {
        "package": "pypi/authlib",
        "versions": [["1.9.11", "1.9.9"], ["1.9.0", "1.9.0"]],
        "vulnerable": ["RSA", "RSA-2048"],
        "pq": ["ML-KEM-768"],
        "without_pq": ["1.9.0"],
        "projects": [["app", "1"]],
        "exposure": "internet",
    }
    d["dependencies"] = {
        "format": 2,
        "as_of": "2026-12-23",
        "problem": "could not update npm: <b>x</b>",
        "packages": [{**row, "team": "ops"}, {**row, "team": "dev", "package": "npm/jose"}],
    }
    c = make(tmp_path, monkeypatch, ["vulnflow-ops-viewer"], json.dumps(d))
    page = c.get("/pqc").data.decode()
    assert "Crypto in dependencies (1)" in page and "CC BY 4.0, 2026-12-23" in page
    assert "<td>pypi/authlib</td><td>1.9.11 (scanned: 1.9.9), 1.9.0</td><td>internet</td>" in page
    assert "<td>RSA</td><td>ML-KEM-768 (not in 1.9.0)</td>" in page
    assert "npm/jose" not in page and "&lt;b&gt;x" in page


def test_page_skips_dependencies_of_another_format(tmp_path, monkeypatch):
    d = doc(datetime.now(UTC))
    d["dependencies"] = {"as_of": "", "problem": "", "packages": [{"team": "ops", "version": "1"}]}
    c = make(tmp_path, monkeypatch, ["vulnflow-ops-viewer"], json.dumps(d))
    r = c.get("/pqc")
    assert r.status_code == 200 and "Crypto in dependencies" not in r.data.decode()


def test_page_without_file_or_login(tmp_path, monkeypatch):
    c = make(tmp_path, monkeypatch, ["vulnflow-soc"], None)
    assert b'href="/pqc"' not in c.get("/").data
    assert b"Not available" in c.get("/pqc").data
    c = make(tmp_path, monkeypatch, ["vulnflow-soc"], "")
    assert b"no dt2dojo round has written the post-quantum inventory yet" in c.get("/pqc").data
    c = make(tmp_path, monkeypatch, [], json.dumps(doc(datetime.now(UTC))))
    assert c.get("/pqc").status_code in (302, 403)
