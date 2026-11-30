"""Saving machines.toml from the start page (#140 phase 2): checks, history, audit.

- check(): vulnflow's own strict loader (config.load_machines) on the candidate text, via
  a temporary file; its message is shown instead of saving.
- save(): refuses when the file changed since the form was loaded (the sha256 the form
  carried), keeps the current version in the history directory (mode 600), then writes
  **in place**: dt2dojo and the receiver bind-mount the single file read-only, and such a
  mount pins the inode, so a write-to-temp-and-rename would leave them reading the old one.
  An audit line (who, when, what, hashes) goes to history/audit.jsonl.
- history(): the kept versions, newest first; undo loads one and saves it like an edit.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

VERSION_RE = re.compile(r"^(\d{8}T\d{6}\.\d{6}Z)-([A-Za-z0-9._@-]{1,64})\.toml$")


class Conflict(Exception):
    """machines.toml changed since the form was loaded."""


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def check(text: str, inventory: Path) -> str:
    """ "" when vulnflow's loader accepts the text, else its message."""
    from vulnflow.config import load_inventory, load_machines

    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "machines.toml"
        f.write_text(text, encoding="utf-8")
        try:
            load_machines(f, load_inventory(inventory).teams)
        except SystemExit as e:  # vulnflow's loaders report a bad file this way
            return str(e).replace(str(f), "machines.toml")
    return ""


def diff(old: str, new: str) -> str:
    return "".join(
        difflib.unified_diff(
            old.splitlines(keepends=True), new.splitlines(keepends=True), "current", "new", n=2
        )
    )


@dataclass
class Version:
    name: str
    when: str  # 20261130T120000Z
    user: str


def safe_user(user: str) -> str:
    return re.sub(r"[^A-Za-z0-9._@-]", "_", user)[:64] or "unknown"


def save(machines: Path, history: Path, new: str, base_sha: str, user: str, what: str) -> str:
    """Write `new` over machines.toml; returns the history version name kept."""
    current = machines.read_text(encoding="utf-8")
    if sha(current) != base_sha:
        raise Conflict("machines.toml changed since this form was loaded; start again")
    history.mkdir(mode=0o700, exist_ok=True)
    now = time.time()  # microseconds: two saves in one second keep two versions
    stamp = time.strftime("%Y%m%dT%H%M%S", time.gmtime(now)) + f".{int(now * 1e6) % 1_000_000:06d}Z"
    name = f"{stamp}-{safe_user(user)}.toml"
    fd = os.open(history / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(current)
    with machines.open("r+", encoding="utf-8") as f:  # same inode: see the module docstring
        f.write(new)
        f.truncate()
        f.flush()
        os.fsync(f.fileno())
    line = {
        "time": stamp,
        "user": user,
        "what": what,
        "before": sha(current),
        "after": sha(new),
        "kept": name,
    }
    fd = os.open(history / "audit.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps(line, sort_keys=True) + "\n")
    return name


def history(directory: Path) -> list[Version]:
    if not directory.is_dir():
        return []
    out = []
    for p in directory.iterdir():
        m = VERSION_RE.match(p.name)
        if m:
            out.append(Version(p.name, m.group(1), m.group(2)))
    return sorted(out, key=lambda v: v.name, reverse=True)


def load_version(directory: Path, name: str) -> str:
    if not VERSION_RE.match(name):  # never a path from the request
        raise FileNotFoundError(name)
    return (directory / name).read_text(encoding="utf-8")


def audit(directory: Path, limit: int = 50) -> list[dict]:
    f = directory / "audit.jsonl"
    if not f.is_file():
        return []
    lines = f.read_text(encoding="utf-8").splitlines()[-limit:]
    return [json.loads(x) for x in reversed(lines) if x.strip()]
