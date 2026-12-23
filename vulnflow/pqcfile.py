"""The post-quantum inventory as a file, for the start page and the TUI (#226 step 4).

`vulnflow pqc` reads every active project's component list and the properties of every
crypto asset: too much for a page request, and the start page has no `data/`. So a
`dt2dojo` round writes `data/pqc.json` at most every REFRESH_HOURS (`update`), and the
page (`webapp/vulnflow_web`, `/pqc`) and the TUI's PQC tab only read it (`read`). Both
show `pqc.attention_from_json`: the same classification and exposure order as
`vulnflow pqc` and `report pqc`.

    {"format": 1, "at": "2026-12-16T10:30:00+00:00",
     "libraries": [{"team": "sysadm", "library": "openssl", "ready": 3, "not_yet": 1,
                    "unknown": 0}],
     "hosts": [HostCrypto.to_json() ...], "code": [CodeCrypto.to_json() ...],
     "devices": [DeviceCrypto.to_json() ...], "errors": [],
     "dependencies": opencbom.Dependencies.to_json()}

`dependencies` is only there with VULNFLOW_OPENCBOM=1 (opencbom.py); an addition to format 1.
It has a format of its own: when it is missing or another one, the file is due at once.

Per team like the fixes file: the page shows each person their teams' rows only. Like
`data/fixes.json` it is bind-mounted into dt2dojo (read-write) and the page (read-only),
which pins its inode: it is rewritten **in place** (fixfile.write), never renamed. A run
with an error leaves the old file alone.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import fixfile

FILE = "pqc.json"
FORMAT = 1
REFRESH_HOURS = 6.0  # rounds run every 30 minutes; the inventory changes daily at most
STALE_HOURS = 2 * REFRESH_HOURS + 1  # older than this: dt2dojo isn't writing it


def snapshot(
    seen: list[Any], hosts: list[Any], code: list[Any], devices: list[Any], now: datetime | None = None,
    dependencies: Any = None,
) -> dict[str, Any]:  # fmt: skip
    from .pqc import summary

    doc: dict[str, Any] = {
        "format": FORMAT,
        "at": (now or datetime.now(UTC)).isoformat(timespec="seconds"),
        "libraries": [
            {"team": t, "library": lib, "ready": ok, "not_yet": no, "unknown": unk}
            for t, lib, ok, no, unk in summary(seen)
        ],
        "hosts": [h.to_json() for h in hosts],
        "code": [c.to_json() for c in code],
        "devices": [d.to_json() for d in devices],
        "errors": [],
    }
    if dependencies is not None:
        doc["dependencies"] = dependencies.to_json()
    return doc


def age_hours(doc: dict[str, Any], now: datetime | None = None) -> float | None:
    try:
        at = datetime.fromisoformat(str(doc.get("at")))
    except ValueError:
        return None
    return ((now or datetime.now(UTC)) - at).total_seconds() / 3600


def due(path: Path, now: datetime | None = None) -> bool:
    """Not written yet, unreadable, or older than REFRESH_HOURS."""
    doc, _ = read(path, sleep=lambda _s: None)
    age = age_hours(doc, now) if doc else None
    return age is None or age >= REFRESH_HOURS


def read(path: Path, sleep: Callable[[float], None] = time.sleep) -> tuple[dict[str, Any] | None, str]:
    """(content, "") or (None, why), like fixfile.read."""
    for i in range(fixfile.READ_TRIES):
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as e:
            return None, f"cannot read {path.name}: {e.strerror}"
        if not text.strip():
            return None, "no dt2dojo round has written the post-quantum inventory yet"
        try:
            doc = json.loads(text)
        except ValueError:
            if i + 1 < fixfile.READ_TRIES:
                sleep(0.2)
                continue
            return None, "the inventory file is being written; reload in a moment"
        if not isinstance(doc, dict) or doc.get("format") != FORMAT:
            return None, "the inventory file has an unknown format (an older or newer vulnflow?)"
        return doc, ""
    return None, "the inventory file is being written; reload in a moment"


def update(
    inv: Any, dt: Any, data_dir: Path, machines: Any, now: datetime | None = None, force: bool = False,
    opencbom: bool = False,
) -> tuple[bool, list[str]]:  # fmt: skip
    """Write data/pqc.json when due; (written, errors). Errors leave the old file.
    `opencbom`: also the crypto in the dependencies (VULNFLOW_OPENCBOM)."""
    from .machines import agent_project
    from .pqc import code_crypto, device_crypto, host_crypto, readiness, weigh

    path = data_dir / FILE
    if opencbom and not force:
        from .opencbom import FORMAT as DEPENDENCIES_FORMAT

        doc, _ = read(path, sleep=lambda _s: None)
        force = ((doc or {}).get("dependencies") or {}).get("format") != DEPENDENCIES_FORMAT
    if not force and not due(path, now):
        return False, []
    cache: dict[str, list[dict[str, Any]]] = {}
    seen, errors = readiness(inv, dt, cache=cache)
    hosts: list[Any] = []
    code: list[Any] = []
    if not errors:
        hosts, errors = host_crypto(inv, dt, agent_project(machines), cache=cache)
    if not errors:
        code, errors = code_crypto(inv, dt, cache=cache)
    deps = None
    if opencbom and not errors:
        from .opencbom import dependency_crypto

        deps, errors = dependency_crypto(inv, dt, data_dir, machines, cache=cache)
    if errors:
        return False, errors
    devices = device_crypto(machines.devices)
    weigh(machines, hosts, code, devices)
    data_dir.mkdir(parents=True, exist_ok=True)
    fixfile.write(path, snapshot(seen, hosts, code, devices, now, deps))
    return True, []
