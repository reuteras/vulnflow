"""Minimal HTTP layer on urllib with an injectable transport (for tests)."""

from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

log = logging.getLogger(__name__)


@dataclass
class Response:
    status: int
    body: bytes
    headers: Mapping[str, str]

    def json(self) -> Any:
        return json.loads(self.body or b"null")

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


Transport = Callable[[str, str, Mapping[str, str], bytes | None, float], Response]

# headers that may go to any origin; every other header of a client (Authorization,
# X-Api-Key, tokens) goes only to the origin of its base URL
SAFE_HEADERS = frozenset({"user-agent", "accept", "content-type"})
# a response body is read up to this; a client sets its own limit (Http(max_bytes=)) when it
# needs another: news.py's feeds 10 MB, the Debian tracker export (~100 MB in 2026-12) and
# NVD's yearly feeds (~26 MB gzipped) more
MAX_RESPONSE_BYTES = 64 * 1024 * 1024


def origin(url: str) -> tuple[str, str, int | None]:
    """(scheme, host, port) with the default port filled in."""
    u = urlsplit(url)
    scheme = u.scheme.lower()
    try:
        port = u.port or {"http": 80, "https": 443}.get(scheme)
    except ValueError:
        port = None
    return scheme, (u.hostname or "").lower(), port


def safe_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() in SAFE_HEADERS}


def shown_url(url: str) -> str:
    """scheme://host[:port]/… for logs and errors: a webhook URL's path is its secret."""
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc.rpartition('@')[2]}/…" if u.path.strip("/") or u.query else url


class _SameOriginRedirects(urllib.request.HTTPRedirectHandler):
    """urllib copies every request header to a redirect target, also on another host or
    from https to http. Here a redirect to another origin keeps only SAFE_HEADERS, and a
    redirect from https to http is refused."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is None:
            return None
        old_o, new_o = origin(req.full_url), origin(new.full_url)
        if old_o[0] == "https" and new_o[0] != "https":
            raise urllib.error.HTTPError(
                req.full_url, code, "refusing a redirect from https to http", headers, fp
            )
        if new_o != old_o:
            kept = safe_headers(dict(new.header_items()))
            new.headers, new.unredirected_hdrs = {}, {}
            for k, v in kept.items():
                new.add_header(k, v)
        return new


_opener = urllib.request.build_opener(_SameOriginRedirects)


def _read(r: Any, max_bytes: int) -> bytes:
    body: bytes = r.read(max_bytes + 1)
    if len(body) > max_bytes:
        raise OSError(f"response larger than {max_bytes} bytes")
    return body


def urllib_transport(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes | None,
    timeout: float,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> Response:
    if not url.startswith(("http://", "https://")):
        raise ValueError(f"refusing non-HTTP URL {shown_url(url)!r}")
    # S310: scheme checked above; URLs come from .env / inventory, not from requests
    req = urllib.request.Request(url, data=body, method=method, headers=dict(headers))  # noqa: S310
    try:
        with _opener.open(req, timeout=timeout) as r:
            return Response(r.status, _read(r, max_bytes), dict(r.headers))
    except urllib.error.HTTPError as e:
        return Response(e.code, _read(e, max_bytes), dict(e.headers or {}))


_URLLIB_TRANSPORT = urllib_transport


class HttpError(RuntimeError):
    def __init__(self, method: str, url: str, resp: Response):
        snippet = resp.body[:500].decode("utf-8", "replace")
        super().__init__(f"{method} {url} -> HTTP {resp.status}: {snippet}")
        self.response = resp


class Http:
    def __init__(
        self,
        base_url: str,
        headers: Mapping[str, str] | None = None,
        transport: Transport | None = None,
        timeout: float = 30.0,
        retries: int = 2,
        *,
        secret_url: bool = False,
        max_bytes: int | None = None,
    ):
        """secret_url: the URL itself is a credential (an incoming webhook), so logs and
        errors show only its scheme and host. max_bytes: largest response body to read
        (urllib transport only)."""
        self.base_url = base_url.rstrip("/")
        self.headers = {"User-Agent": "vulnflow/0.1", **(headers or {})}
        self.transport = transport or urllib_transport
        self.max_bytes = max_bytes
        self.timeout = timeout
        self.retries = retries
        self.secret_url = secret_url

    def url(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        if not path:
            return self.base_url
        if path.startswith("?"):
            return f"{self.base_url}{path}"
        return f"{self.base_url}/{path.lstrip('/')}"

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        body: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        expect_ok: bool = True,
    ) -> Response:
        url = self.url(path)
        # the client's own headers (its credentials) only to its own origin, e.g. not to
        # an absolute `next` link that points elsewhere; per-call headers are explicit
        own = self.headers if origin(url) == origin(self.base_url) else safe_headers(self.headers)
        hdrs = {**own, **(headers or {})}
        if json_body is not None:
            body = json.dumps(json_body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        shown = shown_url(url) if self.secret_url else url
        attempt = 0
        while True:
            try:
                if self.max_bytes and self.transport is _URLLIB_TRANSPORT:
                    resp = urllib_transport(
                        method, url, hdrs, body, self.timeout, max_bytes=self.max_bytes
                    )
                else:
                    resp = self.transport(method, url, hdrs, body, self.timeout)
            except OSError as e:  # network errors
                if attempt >= self.retries:
                    raise
                attempt += 1
                log.warning("network error on %s %s (%s), retry %d", method, shown, e, attempt)
                time.sleep(2**attempt)
                continue
            if resp.status in (429, 502, 503, 504) and attempt < self.retries:
                attempt += 1
                time.sleep(2**attempt)
                continue
            if expect_ok and not resp.ok:
                raise HttpError(method, shown, resp)
            return resp

    def get(self, path: str, **kw: Any) -> Response:
        return self.request("GET", path, **kw)

    def put(self, path: str, **kw: Any) -> Response:
        return self.request("PUT", path, **kw)

    def post(self, path: str, **kw: Any) -> Response:
        return self.request("POST", path, **kw)


def multipart(
    fields: Mapping[str, str | list[str]], files: Mapping[str, tuple[str, bytes, str]]
) -> tuple[bytes, str]:
    """Build a multipart/form-data body.

    fields: name -> value, or name -> list of values (sent as repeated fields).
    files:  name -> (filename, content, content_type).
    """
    boundary = f"----vulnflow{uuid.uuid4().hex}"
    out = bytearray()
    for name, value in fields.items():
        for v in value if isinstance(value, list) else [value]:
            out += f"--{boundary}\r\n".encode()
            out += f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode()
            out += str(v).encode() + b"\r\n"
    for name, (filename, content, ctype) in files.items():
        out += f"--{boundary}\r\n".encode()
        out += (f'Content-Disposition: form-data; name="{name}"; filename="{filename}"\r\n').encode()
        out += f"Content-Type: {ctype}\r\n\r\n".encode()
        out += content + b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return bytes(out), f"multipart/form-data; boundary={boundary}"
