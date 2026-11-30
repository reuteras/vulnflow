"""Start page: links to the services, from the browser-facing URLs in .env.

`vulnflow web` runs it in the glue service `web`, published on 127.0.0.1:VULNFLOW_WEB_PORT;
with VULNFLOW_TS_HOST set, `tailscale serve` publishes it on https://<host> (443). The page
is rendered once at start (compose recreates the container when .env changes). It shows
login user names, never passwords, and has no state, scripts or forms. Health and config
editing (#140) come later.
"""

from __future__ import annotations

import html
import json
import logging
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

log = logging.getLogger(__name__)

# No scripts, frames, forms or outside resources; inline CSS only
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; "
        "form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-cache",
}


@dataclass(frozen=True)
class Service:
    name: str
    url: str
    description: str
    login: str


def browser_url(url: str) -> str:
    """`url` when it is an absolute http(s) URL, else "" (the card is left out)."""
    u = urlsplit(url.strip())
    if u.scheme not in ("http", "https") or not u.hostname:
        return ""
    return url.strip().rstrip("/")


_CSS = """
:root { color-scheme: light dark; --bg: #f6f7f9; --card: #fff; --fg: #1d2330;
  --muted: #5b6475; --line: #d9dde5; --accent: #2457c5; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #14171d; --card: #1c2029; --fg: #e6e9ef; --muted: #9aa3b5;
    --line: #2c3240; --accent: #7aa5ff; }
}
body { margin: 0; background: var(--bg); color: var(--fg);
  font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
main { max-width: 52rem; margin: 0 auto; padding: 2.5rem 1rem; }
h1 { margin: 0 0 .25rem; font-size: 1.6rem; }
p { margin: 0 0 1.5rem; color: var(--muted); }
ul { list-style: none; margin: 0; padding: 0; display: grid; gap: .75rem;
  grid-template-columns: repeat(auto-fill, minmax(15rem, 1fr)); }
a { display: flex; flex-direction: column; gap: .2rem; height: 100%; box-sizing: border-box;
  padding: 1rem; background: var(--card); border: 1px solid var(--line); border-radius: 8px;
  color: inherit; text-decoration: none; }
a:hover, a:focus-visible { border-color: var(--accent); }
strong { color: var(--accent); font-size: 1.1rem; }
.url { font: 12px ui-monospace, SFMono-Regular, Menlo, monospace; color: var(--muted);
  overflow-wrap: anywhere; }
.login { margin-top: auto; padding-top: .5rem; font-size: 13px; color: var(--muted); }
"""


def render(services: list[Service]) -> bytes:
    """The start page; services without a usable URL are left out."""
    cards = []
    for s in services:
        url = browser_url(s.url)
        if not url:
            continue
        e = html.escape
        cards.append(
            f'<li><a href="{e(url)}"><strong>{e(s.name)}</strong>'
            f'<span class="url">{e(url)}</span><span>{e(s.description)}</span>'
            f'<span class="login">login: {e(s.login)} (password in .env)</span></a></li>'
        )
    body = "\n".join(cards) or "<li>No service URLs in .env.</li>"
    page = (
        '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>vulnflow</title>\n<style>{_CSS}</style>\n</head>\n<body>\n<main>\n"
        "<h1>vulnflow</h1>\n<p>Vulnerability management stack on this host.</p>\n"
        f"<ul>\n{body}\n</ul>\n</main>\n</body>\n</html>\n"
    )
    return page.encode()


def make_handler(page: bytes) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "vulnflow"
        sys_version = ""
        timeout = 30  # socket timeout: a slow or silent client doesn't hold a thread

        def _send(self, code: int, ctype: str, data: bytes, body: bool = True) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            if body:
                self.wfile.write(data)

        def _route(self, body: bool) -> None:
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                self._send(200, "text/html; charset=utf-8", page, body)
            elif path == "/healthz":
                self._send(200, "application/json", json.dumps({"status": "ok"}).encode(), body)
            else:
                self._send(404, "text/plain; charset=utf-8", b"not found\n", body)

        def do_GET(self) -> None:
            self._route(body=True)

        def do_HEAD(self) -> None:
            self._route(body=False)

        def log_message(self, fmt: str, *args: Any) -> None:
            log.debug("http: " + fmt, *args)

    return Handler


def serve(page: bytes, host: str, port: int) -> None:
    httpd = ThreadingHTTPServer((host, port), make_handler(page))
    log.info("start page on %s:%d", host, port)
    httpd.serve_forever()
