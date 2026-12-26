#!/usr/bin/env python3
"""vulnflow agent: build this machine's SBOMs and push them to Dependency-Track.

    vulnflow-agent.py [--config PATH] [--dry-run | --out DIR]

Runs on every server and laptop from a timer (deploy/agent/: systemd on Linux, launchd on
macOS); nothing connects *to* the machine. The config is written per host on the vulnflow
server by `python3 -m vulnflow agent-bundle` (from machines.toml) and copied here
with the host's own Dependency-Track API key, in a file next to it called `key` (mode 600).

Default config path: /etc/vulnflow-agent/config.json on Linux,
~/.config/vulnflow-agent/config.json on macOS, or $VULNFLOW_AGENT_CONFIG.

Who runs it: the user who installed it (on Linux deploy/agent/install-linux.sh sets User=
in vulnflow-agent.service to $SUDO_USER; on macOS a LaunchAgent). The config's "role" is
"user" there, and the agent refuses to run it as root. A host whose containers scan has
to see root's podman or other users' rootless podman (containers_as = "root" in
machines.toml) also gets config-root.json, role "root", for vulnflow-agent-root.service:
that instance must run as root and scans only containers, with tools only from ROOT_PATH
owned by root.

Self-contained on purpose: standard library only, one file, and it must keep running on the
Python 3 that ships with macOS (3.9). syft (https://github.com/anchore/syft) does the
package cataloguing; Homebrew and macOS apps are read directly.

Dependency-Track projects, each tagged with its owner (team-<team>) and kind-<kind>:
  host:<host>        the host scans (system, brew, languages, apps) merged into one SBOM
  container:<image>  one per running container image of docker, root's podman (needs its
                     API socket: podman.socket) and users' rootless podman (exported as an
                     OCI archive on stdout to a file under /var/tmp); Forgejo runner job
                     containers are skipped; version <tag>+<host>, so each host has
                     its own project for an image (project_version)
  code:<name>        a directory with application code and its installed dependencies

An upload replaces a project's components, so a project is only uploaded when every scan
that makes it up worked; otherwise the previous SBOM stays. A failing container or code
project does not hold back the others. Exit code 1 if anything failed.

Kernels: the host SBOM carries only the running kernel (`uname -r`). Kernel packages that
are installed but not booted, linux-libc-dev and syft's /boot/vmlinuz-* entries are
dropped (every kernel CVE matches them); a self-built kernel (no package, or a
`make bindeb-pkg` one from source linux-upstream, whose packages are all dropped) is added
as linux_kernel with an NVD CPE. Container SBOMs carry no kernel-source packages.

Homebrew and app components are matched by CPE only (no package-URL type, no OSV data).
NVD vendor names can't be derived from Homebrew metadata: the default guess is vendor =
product, CPE_VENDORS has a few known exceptions, and `[cpe_map]` in machines.toml (copied
into the config) overrides both. A formula's version is sent without Homebrew's `_N`
revision (NVD doesn't know it), with the revision and the advisories the installed
formula's patches `resolves` as properties (from <cellar>/<name>/<version>/.brew/<name>.rb,
read locally); vulnflow's `brew-backports` closes those findings.
What Homebrew itself says is out of date (`outdated` and the newest version in the same
`brew info` output) goes into one `data` component, vulnflow-client-status, for the
weekly report's patch compliance of clients (#213).

Image links: a container's SBOM keeps the image's own OCI labels
org.opencontainers.image.source / .url / .version / .revision (syft 1.57.2 writes them as
`syft:image:labels:<key>` properties of the SBOM's metadata, which merge_boms drops) in one
`data` component, vulnflow-image, so the start page's fixes can link to the image's project.

Carriers (#217): a component found inside a binary (a Go module in /usr/bin/containerd) gets
`vulnflow:carrier`, the packages that carry its files and whether the host's package index
has a newer version: "apt containerd.io 2.4.2-4 current 2026-12-02" (dpkg's file lists and
`apt-cache policy`; the date is the last `apt update`) or "brew gh 2.60.0 -> 2.61.0
2026-12-01" (the Cellar path and Homebrew's `outdated`). Nothing is fetched; a component
with any file no package owns gets none.

Go reachability (#211, off unless the host's config names a govulncheck binary): each Go
binary the host scans found is checked with `govulncheck -mode=binary -json` against a
local copy of the whole Go vulnerability database (vuln.go.dev/vulndb.zip, fetched at most
once a day into ~/.cache/vulnflow-agent; never govulncheck's online mode, which would ask
about each module). The levels go on the module's component as properties
(`vulnflow:govulncheck:<GO-id>` = "<module|package|symbol> <where> <aliases>"), and only for a
module whose every binary was scanned; vulnflow's `go-reach` closes what isn't reachable.
Container images too (#225, container_go_check): their Go binaries are copied out of the
running container and checked as `nobody` (never root); one the container changed at
runtime is skipped; for rootless podman every step runs as the container's user.
docs/reachability.md has the design.

Loaded libraries (#225, phase 3): `--sample` (root, vulnflow-agent-sample.timer, every 2 h)
reads /proc/<pid>/maps of every container process and records the mapped files per image
ID in /var/lib/vulnflow-agent/loaded.json; nothing else. The daily run maps them to the
OS packages that ship a shared library, using syft's file lists and dependencies from the
same scan (`-o syft-json`), and adds a `vulnflow-loaded` data component to the image's SBOM
with the packages never seen loaded. A package that an on-demand program, module or plugin
could load (itself or through the packages that depend on it: ffmpeg's libraries in an app
that runs ffmpeg once a month) is never listed: samples can't see that. The server decides
what the list means (holdback.py).

Host crypto facts (#226, off unless the config has "crypto", from `crypto = true` in
machines.toml): the sshd's key exchange, host key, cipher and MAC settings (`sshd -T` when it
works as this user, else sshd_config), its host keys (the .pub files), the SSH client's
settings for this user (`ssh -G`, nothing connects) and the certificates
under `cert_dirs`, as CycloneDX 1.6 `cryptographic-asset` components with `vulnflow:crypto:*`
properties in the host SBOM (add_crypto). A file with a private key in it is skipped whole.
Only with `tls_ports` (off by default) does it connect, and then only to 127.0.0.1 on those
ports: one TLS handshake each (`openssl s_client`, no data sent) to see whether the
listener negotiates a post-quantum hybrid group. `vulnflow pqc` on the server reads them.

Upstream behaviour relied on: `syft scan ... -o cyclonedx-json -q` writes the SBOM to stdout,
SYFT_FILE_METADATA_SELECTION=none stops the `file` components (syft 1.57.2), and the
`podman:` source talks to the podman API socket;
`brew info --json=v2 --installed` (formulae[].installed[].version, casks[].installed) was
checked against Homebrew on macOS on 2026-11-21; Dependency-Track 5.2.2 PUT /api/v1/bom
(BOM_UPLOAD, plus PROJECT_CREATION_UPLOAD for autoCreate; projectTags are applied when the
project is created).
"""

from __future__ import annotations

import argparse
import base64
import glob
import hashlib
import io
import json
import os
import plistlib
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable, Container
from pathlib import Path
from typing import Any
from urllib.parse import quote

CONFIG_FORMAT = 1
NOTHING_TO_SCAN = 3  # exit code of a scan with nothing to look at (no brew, not macOS)
EXTRA_PATH = (
    "/opt/homebrew/bin",
    "/usr/local/bin",
    "/home/linuxbrew/.linuxbrew/bin",
    "/usr/bin",
    "/bin",
)
# as root, tools are looked up and run only from these (the OS's own directories), and
# only when root owns them all the way up; anything else runs as its owner or not at all
ROOT_PATH = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")
SYSTEM_EXCLUDES = (
    "./proc/**",
    "./sys/**",
    "./dev/**",
    "./run/**",
    "./home/**",
    "./tmp/**",
    "./root/.cache/**",  # uv/pip download caches, not installed software
    "./var/cache/**",  # downloaded .deb files
    "./var/lib/docker/**",  # images belong to the containers scan
    "./var/lib/containerd/**",
    "./var/lib/containers/**",  # podman/buildah storage
    # one component per kernel module (1,100+); the kernel itself is found from /boot and
    # dpkg. The systemd unit's ProtectKernelModules hides these anyway, so a run by hand
    # and a timer run give the same SBOM.
    "./usr/lib/modules/**",
    "./lib/modules/**",
)
# syft lists every file a package owns as a `file` component (40k+ on a Debian server);
# Dependency-Track can't match files, so they are neither catalogued nor uploaded.
SYFT_ENV = {"SYFT_FILE_METADATA_SELECTION": "none"}
# syft's log lines on stderr: "[0001] ERROR \x1b[31mcould not ...\x1b[0m"
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
LOG_PREFIX_RE = re.compile(r"^\[\d+\]\s+(?:ERROR|WARN)\s+")
PODMAN_SOCKET_HINT = "is the podman socket on? (systemctl enable --now podman.socket)"
# Forgejo/Gitea runner containers only live while a workflow runs; they are not part of the
# host. forgejo-runner v13.2.1 (act/runner/run_context.go) names them from the prefix
# FORGEJO-ACTIONS-TASK-<id>: the job `<prefix>_WORKFLOW-<sha256>_JOB-<job>`, a docker
# action's step `<prefix>-WORKFLOW-<sha256>-JOB-<job>_STEP-<step>` (underscores in the job
# name become dashes), a service the joined name cut to 63 characters plus `-<sha256>`.
# Without a prefix (plain act), the WORKFLOW-<sha256> part is still recognised.
RUNNER_JOB_RE = re.compile(r"^(FORGEJO|GITEA)-ACTIONS-TASK-|(^|[_-])WORKFLOW-[0-9a-f]{64}([_-]|$)")
# syft's TMPDIR (it unpacks a docker/podman image there) and rootless podman's image
# archives; on disk, because /tmp is often a tmpfs smaller than a large image (Debian 13)
ARCHIVE_DIR = "/var/tmp"  # noqa: S108 - only as mkdtemp() parent (private 700 dir)
# relative to $HOME; plus `npm root -g` when npm exists
DEFAULT_LANGUAGE_PATHS = (
    ".local/share/uv/tools",
    ".local/pipx/venvs",
    ".local/share/pipx/venvs",
    ".cargo/bin",
)
APP_DIRS = ("/Applications", "~/Applications")
# formula/cask/bundle name -> "vendor:product" as NVD spells it, where they differ
CPE_VENDORS = {
    "bash": "gnu:bash",
    # Docker Desktop: the bundle-id guess (docker:docker) is Docker Engine, whose 17.x-20.x
    # ranges matched Desktop 4.x (seen: 16 findings, CVE-2018-10892 ... CVE-2021-21285).
    # NVD lists Desktop's own CVEs as docker:desktop (checked: CVE-2024-8695).
    "com.docker.docker": "docker:desktop",
    "coreutils": "gnu:coreutils",
    "curl": "haxx:curl",
    "git": "git-scm:git",
    "gnupg": "gnupg:gnupg",
    "node": "nodejs:node.js",
    "openssl": "openssl:openssl",
    "python": "python:python",
    "sqlite": "sqlite:sqlite",
    "vim": "vim:vim",
    "wget": "gnu:wget",
}

Doc = dict[str, Any]  # runtime alias: PEP 585 generics work on 3.9


class ScanError(RuntimeError):
    pass


class NothingToScan(Exception):
    pass


# ------------------------------------------------------------------------ running tools
def _all_path() -> str:
    parts = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    home_bin = str(Path.home() / ".local" / "bin")
    for p in (home_bin, *EXTRA_PATH):
        if p not in parts:
            parts.append(p)
    return os.pathsep.join(parts)


def _chain(path: str) -> list[str]:
    """path and every directory above it, both as written (where a symlink lives: whoever
    can write there can re-point it) and resolved (what actually runs)."""
    out: list[str] = []
    for p in (os.path.abspath(path), os.path.realpath(path)):
        while True:
            if p not in out:
                out.append(p)
            parent = os.path.dirname(p)
            if parent == p:
                break
            p = parent
    return out


def _untrusted_by(path: str) -> int | None:
    """None when root can trust path: everything on _chain(path) is owned by root and not
    writable by group or others. Otherwise the uid of the first non-root owner on it (who
    could replace the file), or 0 when root owns all of it but something is
    group/world-writable."""
    bad: int | None = None
    for p in _chain(path):
        st = os.lstat(p) if os.path.islink(p) else os.stat(p)
        if st.st_uid != 0:
            return st.st_uid
        if not os.path.islink(p) and st.st_mode & 0o022:  # a symlink's own mode is 777
            bad = 0
    return bad


def _root_safe(path: str) -> bool:
    if os.geteuid() != 0:
        return True
    try:
        return _untrusted_by(path) is None
    except OSError:
        return False


def search_path() -> str:
    """PATH for finding and running tools. As root (the agent on Linux) only ROOT_PATH,
    and of that only the directories root owns all the way up: PATH from the environment,
    ~/.local/bin or linuxbrew's bin are never searched as root."""
    if os.geteuid() != 0:
        return _all_path()
    return os.pathsep.join(p for p in ROOT_PATH if os.path.isdir(p) and _root_safe(p))


def which(tool: str) -> str | None:
    """A tool that may run as us: as root, only from ROOT_PATH and owned by root (the
    file, a symlink to it, and every directory above both)."""
    exe = shutil.which(tool, path=search_path())
    return exe if exe and _root_safe(exe) else None


def user_tool(tool: str) -> tuple[str, dict[str, Any]] | None:
    """(exe, run() keywords) for a tool that can do its job as another user (brew, npm):
    as root, one outside ROOT_PATH or that root can't trust runs as the user who could
    replace it."""
    exe = which(tool)
    if exe:
        return exe, {}
    exe = shutil.which(tool, path=_all_path())
    if not exe:
        return None
    try:
        uid = _untrusted_by(exe)
    except OSError as e:
        raise ScanError(f"cannot check {exe}: {e}") from e
    if not uid:
        raise ScanError(f"{exe} or a directory above it is writable by others; not running it")
    return exe, as_user(pwd.getpwuid(uid))


def run(
    argv: list[str], timeout: float = 1800, stdout_file: Any = None, **kw: Any
) -> tuple[int, str, str]:
    """Run argv (never through a shell); returns (code, stdout, stderr). With stdout_file
    (an open binary file) stdout goes there instead and "" is returned for it."""
    env = kw.pop("env", None) or {**os.environ, "PATH": search_path()}
    out: dict[str, Any] = (
        {"stdout": stdout_file, "stderr": subprocess.PIPE} if stdout_file else {"capture_output": True}
    )
    try:
        r = subprocess.run(  # noqa: S603 - argv list from fixed tools and config paths
            argv, timeout=timeout, check=False, env=env, **out, **kw
        )
    except subprocess.TimeoutExpired as e:
        raise ScanError(f"{argv[0]} timed out after {timeout:.0f}s") from e
    except OSError as e:
        raise ScanError(f"cannot run {argv[0]}: {e}") from e
    stdout = "" if stdout_file else r.stdout.decode("utf-8", "replace")
    return r.returncode, stdout, r.stderr.decode("utf-8", "replace")


class PackageFiles:
    """syft's file lists of the OS packages that ship a shared library (package_files), the
    dependency graph and on-demand files of all packages (package_graph), or why there are
    none."""

    def __init__(self) -> None:
        self.packages: dict[str, set[str]] = {}
        self.entries: dict[str, set[str]] = {}  # purl -> its on-demand files (_on_demand)
        self.needed_by: dict[str, set[str]] = {}  # purl -> the purls that depend on it
        self.error = ""

    def on_demand(self, purl: str, seen: Container[str]) -> bool:
        """Could this package be loaded between samples? Yes when it, or any package that
        depends on it (directly or further up), has an on-demand file that no sample saw
        mapped: a program that isn't running, a language module, a plugin. A sampled
        program loads what it links at its start, so it doesn't count."""
        todo, done = [purl], {purl}
        while todo:
            p = todo.pop()
            if any(f not in seen for f in self.entries.get(p, ())):
                return True
            for q in self.needed_by.get(p, ()):
                if q not in done:
                    done.add(q)
                    todo.append(q)
        return False


def syft(
    target: str,
    extra: tuple[str, ...] = (),
    as_pw: pwd.struct_passwd | None = None,
    files: PackageFiles | None = None,
) -> list[Doc]:
    """syft's SBOM of target. as_pw: run it as that user (as root, for what a user made: a
    rootless image is that user's, so root doesn't parse it). files: filled with the
    packages that ship a shared library and their files (package_files), from a second
    output of the same run (syft-json); not with as_pw."""
    exe = which("syft")
    if not exe:
        raise ScanError("syft not installed")
    work = tempfile.mkdtemp(prefix="vulnflow-syft-", dir=ARCHIVE_DIR)
    try:
        kw: dict[str, Any] = {}
        env = {**os.environ, "PATH": search_path(), **SYFT_ENV, "TMPDIR": work}
        if as_pw is not None:
            os.chown(work, as_pw.pw_uid, as_pw.pw_gid)
            kw = as_user(as_pw)
            env = {**kw.pop("env"), "PATH": search_path(), **SYFT_ENV, "TMPDIR": work}
        # no -q: under -q syft exits 1 without a word on stderr, even for "no space left on
        # device"; without it a successful scan writes nothing there either
        argv = [exe, "scan", target, *extra, "-o", "cyclonedx-json"]
        listing = Path(work) / "files.json"
        if files is not None and as_pw is None:
            argv += ["-o", f"syft-json={listing}"]
        code, out, err = run(argv, env=env, **kw)
        if code == 0 and files is not None and as_pw is None:
            try:
                listed = json.loads(listing.read_text(encoding="utf-8"))
                files.packages = package_files(listed)
                files.entries, files.needed_by, deps = package_graph(listed)
                if files.packages and not deps:  # without them nothing is on_demand
                    files.error = "syft-json has no package dependencies"
            except (OSError, ValueError) as e:  # the SBOM is still good
                files.error = f"syft-json: {e}"
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if code != 0:
        raise ScanError(f"syft {target} failed ({code}): {syft_error(err)}")
    return no_apt_python_copies(parse_docs(out))


# Where apt (Debian, Ubuntu) installs python3-* packages; pip installs elsewhere
# (/usr/local/lib/python3.X/dist-packages, venvs' site-packages)
APT_PYTHON_DIR = "/usr/lib/python3/dist-packages/"


def absolute(path: str) -> str:
    """A syft location as an absolute path: `usr/lib/x` and `./usr/lib/x` -> `/usr/lib/x`."""
    if path.startswith("./"):
        path = path[2:]
    return path if path.startswith("/") else "/" + path


def no_apt_python_copies(docs: list[Doc]) -> list[Doc]:
    """Drop the pkg:pypi copies syft makes of apt's python3-* packages.

    syft reports python3-urllib3 2.3.0-3+deb13u2 as a deb and, from its dist-info, again as
    pkg:pypi/urllib3@2.3.0; the PyPI one matches every upstream CVE Debian has backported a
    fix for (seen 2026-11-24: 47 findings on 4 Debian hosts, all such copies). The deb stays
    and carries the right version.

    syft 1.57.2 writes a `dir:/` scan's paths relative to the root (`usr/lib/python3/...`,
    no leading slash; seen 2026-11-25, when the copies were still uploaded), so paths are
    made absolute before the comparison."""
    out = []
    for d in docs:
        keep = []
        for c in d.get("components") or []:
            paths = [
                str(p.get("value", ""))
                for p in c.get("properties") or []
                if str(p.get("name", "")).startswith("syft:location:")
                and str(p.get("name", "")).endswith(":path")
            ]
            if (
                str(c.get("purl", "")).startswith("pkg:pypi/")
                and paths
                and all(absolute(x).startswith(APT_PYTHON_DIR) for x in paths)
            ):
                continue
            keep.append(c)
        out.append({**d, "components": keep})
    return out


def syft_error(err: str, limit: int = 400) -> str:
    """The ERROR lines of syft's stderr, else its last line, without colours or log prefix.
    Go wraps errors outside-in, so the cause is at the end: a long message keeps its tail."""
    lines = [ANSI_RE.sub("", ln).strip() for ln in err.splitlines()]
    lines = [ln for ln in lines if ln]
    errors = [ln for ln in lines if re.match(r"^\[\d+\]\s+ERROR\s", ln)]
    msg = "; ".join(LOG_PREFIX_RE.sub("", ln) for ln in errors or lines[-1:])
    if not msg:
        return "no error output"
    return msg if len(msg) <= limit else "…" + msg[-(limit - 1) :]


# ----------------------------------------------------------------------- CycloneDX bits
def parse_docs(raw: str) -> list[Doc]:
    """Zero or more concatenated JSON documents."""
    dec = json.JSONDecoder()
    docs: list[Doc] = []
    i, n = 0, len(raw)
    while True:
        while i < n and raw[i].isspace():
            i += 1
        if i >= n:
            return docs
        try:
            obj, i = dec.raw_decode(raw, i)
        except ValueError as e:
            raise ScanError(f"invalid JSON: {e}") from e
        if not isinstance(obj, dict):
            raise ScanError("invalid JSON: expected an object")
        docs.append(obj)


def _spec_key(doc: Doc) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(doc.get("specVersion", "1.5"))))


# syft's per-file properties: syft:location:<n>:path, syft:location:<n>:layerID
LOCATION_RE = re.compile(r"^syft:location:(\d+):(.+)$")
MAX_LOCATIONS = 25  # a Go module can be in hundreds of binaries; enough to find them


def _locations(c: Doc) -> list[list[Doc]]:
    """The component's syft location properties, one list per location index."""
    by: dict[int, list[Doc]] = {}
    for p in c.get("properties") or []:
        m = LOCATION_RE.match(str(p.get("name", "")))
        if m:
            by.setdefault(int(m.group(1)), []).append(p)
    return [by[i] for i in sorted(by)]


def add_locations(kept: Doc, dup: Doc) -> None:
    """Copy the file locations of a dropped duplicate onto the component that stays, so
    Dependency-Track keeps every path (`vulnflow where`): stdlib go1.24.4 is one component
    for podman, buildah and skopeo alike."""
    have = _locations(kept)

    def path_of(loc: list[Doc]) -> str:
        return next((str(p.get("value", "")) for p in loc if str(p["name"]).endswith(":path")), "")

    paths = {path_of(loc) for loc in have}
    props = list(kept.get("properties") or [])
    n = 1 + max((int(str(loc[0]["name"]).split(":")[2]) for loc in have), default=-1)
    for loc in _locations(dup):
        if n >= MAX_LOCATIONS:
            break
        path = path_of(loc)
        if not path or path in paths:
            continue
        paths.add(path)
        for p in loc:
            field = str(p["name"]).split(":", 3)[3]  # syft:location:<i>:<field>
            props.append({**p, "name": f"syft:location:{n}:{field}"})
        n += 1
    kept["properties"] = props


# Package types whose syft CPE is dropped (#196); clients.NO_CPE_PURLS is the same tuple.
NO_CPE_PURLS = ("pkg:golang/", "pkg:cargo/", "pkg:pypi/")


def drop_pkg_cpe(c: Doc) -> Doc:
    """A Go module, Rust crate or Python package without syft's CPE (#196): Dependency-Track's
    NVD analyzer matches a CPE by name, and for these the name is often another product or
    version scheme (google:protobuf is protobuf's C++/Java/Python code, Prometheus 3.x is
    module v0.315.x, tokio:tokio gets mio's CVEs). OSV covers them by package URL, which
    stays. Same rule as vulnflow's clients.drop_pkg_cpes for SBOMs vulnflow uploads itself."""
    if not str(c.get("purl") or "").startswith(NO_CPE_PURLS):
        return c
    out = {k: v for k, v in c.items() if k != "cpe"}
    props = [p for p in c.get("properties") or [] if p.get("name") != "syft:cpe23"]
    if "properties" in c:
        out["properties"] = props
    return out


def merge_boms(docs: list[Doc]) -> Doc:
    """The union of all components, duplicates and `file` entries dropped, in one CycloneDX
    document. A duplicate's file locations are kept on the component that stays. Go modules,
    Rust crates and Python packages lose syft's CPE (drop_pkg_cpe).

    Metadata and the dependency graph are dropped (not needed for matching); specVersion is
    the highest of the inputs so newer syft fields stay valid."""
    spec = max((_spec_key(d) for d in docs), default=(1, 5))
    seen: dict[tuple[Any, ...], Doc] = {}
    comps: list[Doc] = []
    for n, d in enumerate(docs):
        for c in d.get("components") or []:
            if c.get("type") == "file":
                continue
            key = (c.get("purl", ""), c.get("name", ""), c.get("version", ""), c.get("type", ""))
            if key in seen:
                add_locations(seen[key], c)
                continue
            kept = {**drop_pkg_cpe(c), "bom-ref": f"s{n}:{c.get('bom-ref') or len(comps)}"}
            seen[key] = kept
            comps.append(kept)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": ".".join(str(x) for x in spec),
        "version": 1,
        "components": comps,
    }


# ---------------------------------------------------------------------- Go reachability
GOVULNDB_URL = "https://vuln.go.dev/vulndb.zip"
GOVULNDB_MAX_AGE = 86400  # seconds between downloads of the whole database
GOVULNDB_MAX_BYTES = 64 * 1024 * 1024  # the zip (3.7 MB on 2026-12-02)
GOVULNDB_MAX_UNPACKED = 512 * 1024 * 1024
# what the database holds (golang.org/x/vuln v1.10.0's file protocol); anything else in the
# zip is not unpacked
GOVULNDB_FILE = re.compile(r"^(index/[a-z]+\.json|ID/GO-\d{4}-\d{4,}\.json)$")
GOVULN_PREFIX = "vulnflow:govulncheck:"
GOVULN_LEVELS = ("module", "package", "symbol")  # vulnerable module, package linked, reachable
GO_BINARIES_MAX = 300
GO_BINARY_MAX_BYTES = 512 * 1024 * 1024  # one binary copied out of a container
ROOT_CACHE = "/var/cache/vulnflow-agent"  # root's: readable by whoever runs govulncheck
GOVULN_VALUE_MAX = 1000  # DT 5.2.2's ComponentProperty.propertyValue is 1024 characters


def cache_dir() -> Path:
    """The user's cache; root's is ROOT_CACHE, since govulncheck reads the database there
    as another user (container_go_check) and root's home is private."""
    if os.geteuid() == 0:
        return Path(ROOT_CACHE)
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "vulnflow-agent"


def _download(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "vulnflow-agent"})  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:  # noqa: S310 - fixed https URL
            data = resp.read(GOVULNDB_MAX_BYTES + 1)
    except (urllib.error.URLError, OSError) as e:
        raise ScanError(f"cannot download {url}: {e}") from e
    if len(data) > GOVULNDB_MAX_BYTES:
        raise ScanError(f"{url} is larger than {GOVULNDB_MAX_BYTES} bytes")
    return data


def unpack_govulndb(data: bytes, dest: Path) -> None:
    """The database's index/ and ID/ files from the zip into dest (which must not exist).
    Names are checked against GOVULNDB_FILE before anything is written, so no entry can
    land outside dest; the unpacked size is capped."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        members = [i for i in zf.infolist() if GOVULNDB_FILE.match(i.filename)]
    except zipfile.BadZipFile as e:
        raise ScanError(f"Go vulnerability database: {e}") from e
    if not any(i.filename == "index/db.json" for i in members):
        raise ScanError("Go vulnerability database: no index/db.json in the zip")
    if sum(i.file_size for i in members) > GOVULNDB_MAX_UNPACKED:
        raise ScanError("Go vulnerability database: too large unpacked")
    for i in members:
        target = dest / i.filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(zf.read(i))


def govulndb(cache: Path, now: float, fetch: Any = None) -> Path:
    """The unpacked database, downloaded again when older than GOVULNDB_MAX_AGE; a failed
    download keeps the old copy."""
    db = cache / "govulndb"
    stamp = cache / "govulndb.fetched"
    fresh = stamp.is_file() and (db / "index" / "db.json").is_file()
    if fresh and now - stamp.stat().st_mtime < GOVULNDB_MAX_AGE:
        return db
    try:
        data = (fetch or _download)(GOVULNDB_URL)
        cache.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="govulndb-", dir=str(cache)))
        try:
            unpack_govulndb(data, work / "db")
            if db.exists():
                shutil.rmtree(db)
            os.replace(str(work / "db"), str(db))
        finally:
            shutil.rmtree(work, ignore_errors=True)
        stamp.write_text(str(int(now)), encoding="utf-8")
    except (ScanError, OSError) as e:
        if fresh:
            return db  # yesterday's database is better than none
        raise ScanError(f"Go vulnerability database: {e}") from e
    return db


def json_stream(raw: str) -> list[Doc]:
    """govulncheck -json writes a stream of indented JSON objects, not one document."""
    dec = json.JSONDecoder()
    out: list[Doc] = []
    i = 0
    while True:
        while i < len(raw) and raw[i].isspace():
            i += 1
        if i >= len(raw):
            return out
        obj, i = dec.raw_decode(raw, i)
        if isinstance(obj, dict):
            out.append(obj)


def _gover(v: str) -> str:
    """govulncheck says v1.24.4 for the standard library and syft go1.24.4: compare both
    without the prefix."""
    v = str(v or "").strip()
    for prefix in ("go", "v"):
        if v.startswith(prefix):
            v = v[len(prefix) :]
    return v


def go_build(msgs: list[Doc]) -> set[tuple[str, str]]:
    """The modules govulncheck read from a binary's build info (its SBOM message), with the
    Go version as `stdlib`, versions as _gover gives them."""
    for m in msgs:
        sbom = m.get("SBOM")
        if isinstance(sbom, dict):
            mods = {
                (str(x.get("path") or ""), _gover(str(x.get("version") or "")))
                for x in sbom.get("modules") or []
                if isinstance(x, dict)
            }
            return mods | {("stdlib", _gover(str(sbom.get("go_version") or "")))}
    return set()


def same_build(msgs: list[Doc], mods: set[tuple[str, str]]) -> bool:
    """Whether govulncheck read the build syft found: every module syft recorded for the
    path with the same version, and no other module (syft lists `stdlib` only sometimes)."""
    got = go_build(msgs)
    return bool(got) and mods <= got and not (got - mods - {m for m in got if m[0] == "stdlib"})


def govulncheck_levels(msgs: list[Doc]) -> tuple[Doc, dict[tuple[str, str], dict[str, list[str]]]]:
    """(config message, {(module, version): {GO-id: [level, where, aliases]}}): the highest
    level govulncheck reached for each advisory, where = the function, package or module."""
    config: Doc = {}
    aliases: dict[str, list[str]] = {}
    out: dict[tuple[str, str], dict[str, list[str]]] = {}
    for m in msgs:
        if isinstance(m.get("config"), dict):
            config = m["config"]
        osv = m.get("osv")
        if isinstance(osv, dict) and osv.get("id"):
            aliases[str(osv["id"])] = [str(x) for x in osv.get("aliases") or []]
    for m in msgs:
        f = m.get("finding")
        if not isinstance(f, dict) or not f.get("trace"):
            continue
        t = f["trace"][0]
        level = "symbol" if t.get("function") else "package" if t.get("package") else "module"
        where = (
            f"{t.get('package')}.{t.get('function')}"
            if level == "symbol"
            else str(t.get("package") or t.get("module") or "")
        )
        key = (str(t.get("module") or ""), _gover(str(t.get("version") or "")))
        vid = str(f.get("osv") or "")
        old = out.setdefault(key, {}).get(vid)
        if old is None or GOVULN_LEVELS.index(level) > GOVULN_LEVELS.index(old[0]):
            out[key][vid] = [level, where, ",".join(aliases.get(vid, []))]
    return config, out


def _go_paths(c: Doc) -> list[str]:
    return [
        absolute(str(p.get("value", "")))
        for loc in _locations(c)
        for p in loc
        if str(p.get("name", "")).endswith(":path") and p.get("value")
    ]


def go_reachability(
    docs: list[Doc],
    exe: str,
    db: Path,
    local: Callable[[str], str] | None = None,
    run_kw: dict[str, Any] | None = None,
    verify: Container[str] = (),
) -> tuple[dict[tuple[str, str], Doc], list[str]]:
    """Run govulncheck on every Go binary in the (unmerged) scan results: ({(module,
    version): {"scanned": text, GO-id: [level, where, aliases]}}, notes). A module is left
    out when any binary that carries it could not be scanned: only a complete answer may
    close a finding. local: the file to check for a binary's path in the SBOM (a copy out
    of a container; ScanError when there is none), default the path itself; run_kw: run()
    keywords for govulncheck (the user it runs as); verify: paths whose result counts only
    when the binary's build info is the one syft recorded for the path (same_build)."""
    binaries: dict[str, set[tuple[str, str]]] = {}
    for d in docs:
        for c in d.get("components") or []:
            if str(c.get("purl") or "").startswith("pkg:golang/"):
                for path in _go_paths(c):
                    binaries.setdefault(path, set()).add(
                        (str(c.get("name")), _gover(str(c.get("version"))))
                    )
    notes: list[str] = []
    failed: set[tuple[str, str]] = set()
    merged: dict[tuple[str, str], Doc] = {}
    config: Doc = {}
    for n, (path, mods) in enumerate(sorted(binaries.items())):
        if n >= GO_BINARIES_MAX or (local is None and not os.path.isfile(path)):
            failed |= mods
            continue
        try:
            target = local(path) if local is not None else path
            argv = [exe, "-mode=binary", "-json", "-db", db.as_uri(), target]
            code, out, err = run(argv, timeout=600, **dict(run_kw or {}))
            if code != 0:
                raise ScanError(f"exit {code}: {err.strip()[-200:]}")
            msgs = json_stream(out)
            if path in verify and not same_build(msgs, mods):
                raise ScanError("changed in the running container, and not the image's build")
            config, levels = govulncheck_levels(msgs)
        except (ScanError, ValueError) as e:
            notes.append(f"govulncheck {path}: {e}")
            failed |= mods
            continue
        for mod in mods:
            got = merged.setdefault(mod, {})
            for vid, v in levels.get(mod, {}).items():
                if vid not in got or GOVULN_LEVELS.index(v[0]) > GOVULN_LEVELS.index(got[vid][0]):
                    got[vid] = v
    scanned = f"{config.get('scanner_version', '?')} db {str(config.get('db_last_modified', '?'))[:10]}"
    out_map: dict[tuple[str, str], Doc] = {}
    for mod, vulns in merged.items():
        if mod not in failed:
            out_map[mod] = {"scanned": scanned, **vulns}
    if len(binaries) > GO_BINARIES_MAX:
        notes.append(f"govulncheck: only {GO_BINARIES_MAX} of {len(binaries)} Go binaries")
    return out_map, notes


def add_go_reachability(sbom: Doc, verdicts: dict[tuple[str, str], Doc]) -> int:
    """govulncheck's levels as properties on the merged components; returns how many."""
    n = 0
    for c in sbom.get("components") or []:
        if not str(c.get("purl") or "").startswith("pkg:golang/"):
            continue
        got = verdicts.get((str(c.get("name")), _gover(str(c.get("version")))))
        if not got:
            continue
        props = list(c.get("properties") or [])
        props.append({"name": GOVULN_PREFIX + "scanned", "value": got["scanned"]})
        for vid, (level, where, aliases) in sorted((k, v) for k, v in got.items() if k != "scanned"):
            props.append(
                {
                    "name": GOVULN_PREFIX + vid,
                    "value": " ".join(x for x in (level, where, aliases) if x)[:GOVULN_VALUE_MAX],
                }
            )
        c["properties"] = props
        n += 1
    return n


def _cpe_part(s: str) -> str:
    return re.sub(r"[^a-z0-9._]", "_", s.lower())


def make_cpe(vendor: str, product: str, version: str) -> str:
    return f"cpe:2.3:a:{_cpe_part(vendor)}:{_cpe_part(product)}:{_cpe_part(version)}:*:*:*:*:*:*:*"


def resolve_cpe(keys: list[str], guess: tuple[str, str], cpe_map: dict[str, str]) -> tuple[str, str]:
    """vendor, product: the operator's map first, then the built-in table, then the guess."""
    for table in (cpe_map, CPE_VENDORS):
        for k in keys:
            if k in table:
                vendor, _, product = table[k].partition(":")
                return vendor, product
    return guess


def component(name: str, version: str, source: str, vp: tuple[str, str], ident: str = "") -> Doc:
    return {
        "type": "application",
        "bom-ref": f"{source}:{ident or name}@{version}",
        "name": name,
        "version": version,
        # No package-URL type exists for Homebrew or app bundles; `generic` is the honest one.
        "purl": f"pkg:generic/{quote(ident or name, safe='')}@{quote(version, safe='')}",
        "cpe": make_cpe(vp[0], vp[1], version),
        "properties": [{"name": "vulnflow:source", "value": source}],
    }


def bom(components: list[Doc]) -> Doc:
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components}


def clean_brew_version(v: Any) -> str:
    """Homebrew appends the bottle revision as `_N` (3.12.7_1); NVD versions don't have it."""
    return re.sub(r"_\d+$", "", str(v or "").strip())


_RESOLVES = re.compile(r"^\s*resolves\s+(.+)$", re.MULTILINE)
_ADVISORY_ID = re.compile(r"^[A-Z][A-Z0-9]*-[A-Za-z0-9._:-]+$")
RESOLVES_MAX = 4000  # characters of the property value; a formula lists a few dozen at most


def brew_resolves(cellar: Path | None, name: str, installed: str) -> list[str]:
    """Advisory ids the installed formula's patches fix (`resolves "CVE-..."` in a `patch do`
    block, homebrew-core 2026-12). Homebrew keeps the formula a package was installed with in
    <cellar>/<name>/<version_revision>/.brew/<name>.rb, so this is exact for what is
    installed and needs no network. [] when there is none or it can't be read."""
    if cellar is None or not installed or "/" in name or "/" in installed:
        return []
    try:
        text = (cellar / name / installed / ".brew" / f"{name}.rb").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return []
    ids: list[str] = []
    for line in _RESOLVES.findall(text):
        for x in re.findall(r'"([^"]+)"', line):
            if _ADVISORY_ID.match(x) and x not in ids:
                ids.append(x)
    return ids


CLIENT_STATUS = "vulnflow-client-status"  # the DATA component with what is out of date (#213)
OUTDATED_MAX = 1000  # characters of the list; DT 5.2.2 keeps 1024 per property value


AGENT = "vulnflow-agent"  # the DATA component that says which agent made the SBOM


def agent_component(path: Path | None = None) -> Doc | None:
    """A CycloneDX `data` component whose version is a hash of this file, so the server can
    tell which hosts run another agent than its checkout has (machines.agent_hash, the same
    rule). No package URL or CPE, so no findings. None when the file can't be read."""
    try:
        digest = hashlib.sha256((path or Path(__file__)).read_bytes()).hexdigest()[:12]
    except OSError:
        return None
    return {"type": "data", "bom-ref": AGENT, "name": AGENT, "version": digest}


def brew_status(info: Doc, index: str = "") -> Doc | None:
    """A CycloneDX `data` component with what Homebrew says is out of date: its own
    `outdated` flags and newest versions from `brew info` (the local index as of the last
    `brew update`; nothing is fetched). The vulnflow server reads it for the weekly report's
    Clients section with one request per host; it has no package URL or CPE, so no
    findings."""
    if not info.get("formulae") and not info.get("casks"):
        return None
    out: list[str] = []
    for f in info.get("formulae") or []:
        if f.get("outdated"):
            installed = [str(i.get("version") or "") for i in f.get("installed") or []]
            latest = str((f.get("versions") or {}).get("stable") or "?")
            out.append(f"{f.get('name')} {installed[-1] if installed else '?'} -> {latest}")
    for c in info.get("casks") or []:
        if c.get("outdated"):
            out.append(f"{c.get('token')} {c.get('installed') or '?'} -> {c.get('version') or '?'}")
    listing = ""
    for item in sorted(out):
        if len(listing) + len(item) + 2 > OUTDATED_MAX:
            break  # never a cut-off entry; the count says how many there are
        listing = f"{listing}, {item}" if listing else item
    props = [{"name": "vulnflow:client:brew-outdated", "value": str(len(out))}]
    if listing:
        props.append({"name": "vulnflow:client:brew-outdated-list", "value": listing})
    if index:  # when Homebrew's index was last updated (carriers, #217)
        props.append({"name": BREW_INDEX, "value": index})
    return {"type": "data", "bom-ref": CLIENT_STATUS, "name": CLIENT_STATUS, "properties": props}


IMAGE_COMPONENT = "vulnflow-image"  # the DATA component with the image's OCI labels
IMAGE_LABEL_PREFIX = "syft:image:labels:"
IMAGE_LABELS = {  # OCI annotation -> our property
    "org.opencontainers.image.source": "vulnflow:image:source",
    "org.opencontainers.image.url": "vulnflow:image:url",
    "org.opencontainers.image.version": "vulnflow:image:version",
    "org.opencontainers.image.revision": "vulnflow:image:revision",
}
IMAGE_LABEL_MAX = 500  # characters; DT 5.2.2 keeps 1024 per property value


def image_status(docs: list[Doc]) -> Doc | None:
    """A CycloneDX `data` component with the image's OCI labels from syft's SBOM metadata
    (the first value of each); None when the image has none of them. No package URL or CPE,
    so no findings. The values are the image author's: vulnflow checks them before it
    shows one as a link."""
    found: dict[str, str] = {}
    for d in docs:
        for p in (d.get("metadata") or {}).get("properties") or []:
            name = str(p.get("name") or "")
            ours = (
                IMAGE_LABELS.get(name[len(IMAGE_LABEL_PREFIX) :])
                if name.startswith(IMAGE_LABEL_PREFIX)
                else None
            )
            value = str(p.get("value") or "").strip()
            if ours and value and len(value) <= IMAGE_LABEL_MAX and ours not in found:
                found[ours] = value
    if not found:
        return None
    props = [{"name": k, "value": v} for k, v in sorted(found.items())]
    return {"type": "data", "bom-ref": IMAGE_COMPONENT, "name": IMAGE_COMPONENT, "properties": props}


# ---------------------------------------------------------------- carriers (#217)
# A bundled dependency (a Go module in /usr/bin/containerd) is fixed when the package that
# carries the binary ships a release with the fix. Whether the package manager has a newer
# version of that package is known locally: dpkg's file lists and `apt-cache policy` (as of
# the host's last `apt update`), Homebrew's `outdated` (as of its last index update).
CARRIER = "vulnflow:carrier"
CARRIER_MAX = 1000  # DT 5.2.2 keeps 1024 characters per property value
BREW_LATEST = "vulnflow:homebrew:latest"  # on an outdated formula: the newest version
BREW_INDEX = "vulnflow:client:brew-index"  # on vulnflow-client-status: the index's date
DPKG_INFO = Path("/var/lib/dpkg/info")
# apt update rewrites lists/partial every run; update-stamp comes with apt's periodic jobs
APT_STAMPS = (Path("/var/lib/apt/lists/partial"), Path("/var/lib/apt/periodic/update-stamp"))
CELLAR_RE = re.compile(r"/(?:Cellar|Caskroom)/([^/]+)/")
USRMERGE = ("/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/")


def newest_day(paths: list[Path]) -> str:
    """The newest mtime of these files or directories (and a directory's entries, one
    level down) as a UTC date; "" when none exists."""
    best = 0.0
    for p in paths:
        try:
            best = max(best, p.stat().st_mtime)
            if p.is_dir():
                for q in p.iterdir():
                    best = max(best, q.stat().st_mtime)
        except OSError:
            continue
    return time.strftime("%Y-%m-%d", time.gmtime(best)) if best else ""


def _usr(path: str) -> str:
    """usrmerge: dpkg may list /bin/x for what syft finds at /usr/bin/x."""
    return "/usr" + path if path.startswith(USRMERGE) else path


def dpkg_owners(paths: set[str], info_dir: Path = DPKG_INFO) -> dict[str, str]:
    """path -> the Debian package whose file list has it (`pkg` or `pkg:arch`)."""
    want: dict[str, list[str]] = {}
    for path in paths:
        want.setdefault(_usr(path), []).append(path)
    out: dict[str, str] = {}
    try:
        lists = sorted(info_dir.glob("*.list"))
    except OSError:
        return out
    for f in lists:
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            for orig in want.get(_usr(line.strip()), ()):
                out.setdefault(orig, f.name[: -len(".list")])
    return out


def parse_apt_policy(text: str) -> dict[str, tuple[str, str]]:
    """`LC_ALL=C apt-cache policy <pkgs>`: name (without :arch) -> (installed, candidate)."""
    out: dict[str, tuple[str, str]] = {}
    name, installed = "", ""
    for line in text.splitlines():
        if line and not line[0].isspace() and line.endswith(":"):
            name, installed = line[:-1].split(":")[0], ""
        elif line.strip().startswith("Installed:"):
            installed = line.split(":", 1)[1].strip()
        elif line.strip().startswith("Candidate:") and name:
            out[name] = (installed, line.split(":", 1)[1].strip())
    return out


def apt_policy(pkgs: set[str]) -> dict[str, tuple[str, str]]:
    if not pkgs or not which("apt-cache"):
        return {}
    env = {**os.environ, "PATH": search_path(), "LC_ALL": "C"}
    code, out, _ = run(["apt-cache", "policy", *sorted(pkgs)], timeout=120, env=env)
    return parse_apt_policy(out) if code == 0 else {}


def _prop(c: Doc, name: str) -> str:
    props = c.get("properties") or []
    return next((str(p.get("value", "")) for p in props if p.get("name") == name), "")


def add_carriers(
    sbom: Doc,
    owners: Callable[[set[str]], dict[str, str]] = dpkg_owners,
    policy: Callable[[set[str]], dict[str, tuple[str, str]]] = apt_policy,
    apt_day: str | None = None,
) -> int:
    """`vulnflow:carrier` on each component found inside binaries (not itself a Debian or
    Homebrew package): one entry per package that carries one of its files, e.g.
    "apt containerd.io 2.4.2-4 current 2026-12-02" or "brew gh 2.60.0 -> 2.61.0 2026-12-01"
    (the date: the package index's last update). Left out when any of its files has no
    known owner: only a complete answer may say "nothing newer". Returns how many."""
    paths_of: dict[int, list[str]] = {}
    for i, c in enumerate(sbom.get("components") or []):
        purl = str(c.get("purl") or "")
        if purl.startswith("pkg:deb/") or _prop(c, "vulnflow:source"):
            continue
        paths = _go_paths(c)
        if paths:
            paths_of[i] = paths
    if not paths_of:
        return 0
    comps = sbom["components"]
    brew_sources = ("homebrew", "homebrew-cask")
    formulae = {str(c.get("name")): c for c in comps if _prop(c, "vulnflow:source") in brew_sources}
    status: Doc = next((c for c in comps if c.get("name") == CLIENT_STATUS), {})
    brew_day = _prop(status, BREW_INDEX) or "?"
    deb_paths = {p for ps in paths_of.values() for p in ps if not CELLAR_RE.search(p)}
    owner = owners(deb_paths) if deb_paths else {}
    apt = policy({o.split(":")[0] for o in owner.values()})
    day = apt_day if apt_day is not None else (newest_day(list(APT_STAMPS)) or "?")
    n = 0
    for i, paths in paths_of.items():
        entries: set[str] = set()
        for path in paths:
            m = CELLAR_RE.search(path)
            if m:
                f = formulae.get(m.group(1))
                if f is None:
                    break
                latest = _prop(f, BREW_LATEST)
                state = f"-> {latest}" if latest else "current"
                entries.add(f"brew {m.group(1)} {f.get('version')} {state} {brew_day}")
                continue
            pkg = owner.get(path, "").split(":")[0]
            installed, candidate = apt.get(pkg, ("", ""))
            if not pkg or installed in ("", "(none)") or candidate in ("", "(none)"):
                break
            state = "current" if candidate == installed else f"-> {candidate}"
            entries.add(f"apt {pkg} {installed} {state} {day}")
        else:
            value = "; ".join(sorted(entries))
            if value and len(value) <= CARRIER_MAX:
                props = [*(comps[i].get("properties") or []), {"name": CARRIER, "value": value}]
                comps[i]["properties"] = props
                n += 1
    return n


def brew_bom(info: Doc, cpe_map: dict[str, str], cellar: Path | None = None, index: str = "") -> Doc:
    """SBOM from `brew info --json=v2 --installed`. With the Cellar, each formula also
    carries its bottle revision and the advisories its patches resolve (properties
    vulnflow:homebrew:revision / vulnflow:homebrew:resolves): the version stays without
    `_N` for NVD, and vulnflow's `brew-backports` closes the findings Homebrew patched."""
    comps: list[Doc] = []
    for f in info.get("formulae") or []:
        name = str(f["name"])
        product = name.split("@")[0]  # python@3.12 -> python
        for inst in f.get("installed") or []:
            raw = str(inst.get("version") or "").strip()
            ver = clean_brew_version(raw)
            if ver:
                vp = resolve_cpe([name, product], (product, product), cpe_map)
                comp = component(name, ver, "homebrew", vp)
                rev = raw[len(ver) + 1 :] if raw.startswith(ver + "_") else ""
                if rev:
                    comp["properties"].append({"name": "vulnflow:homebrew:revision", "value": rev})
                ids = brew_resolves(cellar, name, raw)
                while ids and len(",".join(ids)) > RESOLVES_MAX:
                    ids.pop()  # never a cut-off id
                if ids:
                    comp["properties"].append(
                        {"name": "vulnflow:homebrew:resolves", "value": ",".join(ids)}
                    )
                latest = str((f.get("versions") or {}).get("stable") or "")
                if f.get("outdated") and latest:
                    comp["properties"].append({"name": BREW_LATEST, "value": latest})
                comps.append(comp)
    for c in info.get("casks") or []:
        token = str(c["token"])
        inst = c.get("installed")
        ver = clean_brew_version(inst if isinstance(inst, str) else c.get("version"))
        if ver:
            comps.append(
                component(token, ver, "homebrew-cask", resolve_cpe([token], (token, token), cpe_map))
            )
    status = brew_status(info, index)
    if status is not None:
        comps.append(status)
    return bom(comps)


def app_entry(plist: Doc, cpe_map: dict[str, str]) -> Doc | None:
    bundle_id = str(plist.get("CFBundleIdentifier") or "")
    name = str(plist.get("CFBundleDisplayName") or plist.get("CFBundleName") or "")
    ver = str(plist.get("CFBundleShortVersionString") or plist.get("CFBundleVersion") or "").strip()
    if not (bundle_id and name and ver):
        return None
    # com.google.Chrome -> google:chrome; org.mozilla.firefox -> mozilla:firefox
    parts = bundle_id.lower().split(".")
    guess = (parts[1], parts[-1]) if len(parts) >= 3 else (parts[-1], parts[-1])
    vp = resolve_cpe([bundle_id, name], guess, cpe_map)
    return component(name, ver, "macos-app", vp, ident=bundle_id)


def apps_bom(plists: list[Doc], cpe_map: dict[str, str]) -> Doc:
    entries = (app_entry(p, cpe_map) for p in plists)
    return bom([c for c in entries if c is not None])


# ---------------------------------------------------------------------------- the scans
def deb_source(c: Doc) -> str:
    """A Debian package's source package (syft's purl `upstream=`, else its own name); "" for
    anything that isn't a .deb."""
    purl = str(c.get("purl", ""))
    if not purl.startswith("pkg:deb/"):
        return ""
    m = re.search(r"[?&]upstream=([^&@%]+)", purl)
    return m.group(1) if m else str(c.get("name", ""))


def is_self_built_kernel_package(c: Doc) -> bool:
    """A kernel packaged by `make bindeb-pkg` (source linux-upstream): no distro tracks it and
    its package names carry no NVD CPE, so the running one is tracked as linux_kernel."""
    return deb_source(c) == "linux-upstream"


def is_kernel_package(c: Doc) -> bool:
    """A Debian/Ubuntu package built from a kernel source (linux, linux-signed-*, a
    self-built linux-upstream): linux-image-*, linux-headers-*, linux-modules-*, the
    linux-image-<flavour> metapackage, linux-libc-dev (userland headers) ... Every kernel
    CVE matches all of them."""
    source = deb_source(c)
    return source == "linux" or source.startswith("linux-signed") or source == "linux-upstream"


def is_boot_kernel(c: Doc) -> bool:
    """syft's linux-kernel(-module) entries, read from /boot/vmlinuz-* (one per kernel file,
    booted or not), with an NVD CPE that carries the distro suffix in the version."""
    purl = str(c.get("purl", ""))
    return purl.startswith(("pkg:generic/linux-kernel@", "pkg:generic/linux-kernel-module"))


def kernel_version(release: str) -> str:
    """`uname -r` -> the upstream version: 7.3.5-hardened1 -> 7.3.5, 6.12.117+deb13-... -> 6.12.117."""
    m = re.match(r"\d+\.\d+(?:\.\d+)?", release)
    return m.group(0) if m else release


def running_kernel_only(docs: list[Doc], release: str) -> list[Doc]:
    """Keep only the kernel that runs. Installed-but-not-booted kernels (old ones Debian
    keeps, a newer one waiting for a reboot), linux-libc-dev and syft's /boot entries are
    dropped. A packaged running kernel is tracked by its package (its CPE would flag fixes
    the distro backported); a self-built one (no package, or bindeb-pkg's linux-upstream
    packages, all dropped) is added as linux_kernel with a clean NVD CPE, so
    Dependency-Track matches it by version."""
    packaged = False
    out: list[Doc] = []
    for d in docs:
        comps = []
        for c in d.get("components") or []:
            if is_boot_kernel(c) or is_self_built_kernel_package(c):
                continue
            if is_kernel_package(c):
                if release not in str(c.get("name", "")):
                    continue
                packaged = packaged or str(c.get("name", "")).startswith("linux-image-")
            comps.append(c)
        out.append({**d, "components": comps})
    if not packaged:
        v = kernel_version(release)
        kernel = {
            "type": "operating-system",
            "name": "linux_kernel",
            "version": v,
            "purl": f"pkg:generic/linux@{quote(v)}",
            "cpe": f"cpe:2.3:o:linux:linux_kernel:{v}:*:*:*:*:*:*:*",
            "description": f"running kernel {release} (not from a package)",
        }
        out.append(bom([kernel]))
    return out


def no_kernel_packages(docs: list[Doc]) -> list[Doc]:
    """A container has no kernel of its own: drop the kernel-source packages (linux-libc-dev)
    that would match every kernel CVE."""
    return [
        {
            **d,
            "components": [
                c for c in d.get("components") or [] if not (is_kernel_package(c) or is_boot_kernel(c))
            ],
        }
        for d in docs
    ]


def scan_system(cfg: Doc) -> list[Doc]:
    if sys.platform == "darwin":
        raise ScanError("the system scan is for Linux; use brew/apps on macOS")
    excludes: tuple[str, ...] = ()
    for x in SYSTEM_EXCLUDES:
        excludes += ("--exclude", x)
    return running_kernel_only(syft("dir:/", excludes), os.uname().release)


def scan_languages(cfg: Doc) -> list[Doc]:
    rel = cfg.get("language_paths") or list(DEFAULT_LANGUAGE_PATHS)
    dirs = [Path.home() / p for p in rel]
    npm = user_tool("npm")
    if npm:
        code, out, _ = run([npm[0], "root", "-g"], timeout=60, **npm[1])
        if code == 0 and out.strip():
            dirs.append(Path(out.strip()))
    docs: list[Doc] = []
    for d in dirs:
        if d.is_dir():
            docs.extend(syft(f"dir:{d}"))
    return docs


def scan_brew(cfg: Doc) -> list[Doc]:
    found = user_tool("brew")
    if not found:
        raise NothingToScan("Homebrew not found")
    brew, kw = found
    if os.geteuid() == 0 and not kw:
        raise ScanError(f"{brew} is owned by root; Homebrew can't run as root")
    env = kw.pop("env", None) or {**os.environ, "PATH": search_path()}
    env.update(HOMEBREW_NO_AUTO_UPDATE="1", HOMEBREW_NO_ANALYTICS="1", HOMEBREW_NO_ENV_HINTS="1")
    code, out, err = run([brew, "info", "--json=v2", "--installed"], timeout=600, env=env, **kw)
    if code != 0:
        raise ScanError(f"brew info failed ({code}): {err.strip()[:300]}")
    docs = parse_docs(out)
    if not docs:
        raise ScanError("brew info printed nothing")
    code, out, _ = run([brew, "--cellar"], timeout=60, env=env, **kw)
    cellar = Path(out.strip()) if code == 0 and out.strip().startswith("/") else None
    code, out, _ = run([brew, "--cache"], timeout=60, env=env, **kw)
    index = newest_day([Path(out.strip()) / "api"]) if code == 0 and out.strip().startswith("/") else ""
    return [brew_bom(docs[0], cfg.get("cpe_map") or {}, cellar, index)]


def read_app_plists() -> list[Doc]:
    out: list[Doc] = []
    for d in APP_DIRS:
        root = Path(d).expanduser()
        if not root.is_dir():
            continue
        for app in sorted(root.glob("*.app")):
            try:
                with (app / "Contents" / "Info.plist").open("rb") as fh:
                    out.append(plistlib.load(fh))
            except (OSError, plistlib.InvalidFileException, ValueError) as e:
                print(f"  note  skip {app}: {e}", file=sys.stderr)
    return out


def scan_apps(cfg: Doc) -> list[Doc]:
    if sys.platform != "darwin":
        raise NothingToScan("not macOS")
    return [apps_bom(read_app_plists(), cfg.get("cpe_map") or {})]


HOST_SCANS = {"system": scan_system, "brew": scan_brew, "languages": scan_languages, "apps": scan_apps}


def clean_version(raw: str) -> str:
    first = raw.strip().splitlines()[0] if raw.strip() else ""
    return re.sub(r"[^A-Za-z0-9._-]", "", first) or "unknown"


def os_version() -> str:
    osr = Path("/etc/os-release")
    if osr.is_file():
        vals = {}
        for line in osr.read_text(encoding="utf-8", errors="replace").splitlines():
            k, _, v = line.partition("=")
            vals[k.strip()] = v.strip().strip('"')
        if vals.get("ID"):
            return clean_version(f"{vals['ID']}-{vals.get('VERSION_ID', '')}".rstrip("-"))
    sw = which("sw_vers")
    if sw:
        code, out, _ = run([sw, "-productVersion"], timeout=30)
        if code == 0:
            return clean_version(f"macos-{out.strip()}")
    return clean_version(f"{os.uname().sysname}-{os.uname().release}")


def split_image(ref: str) -> tuple[str, str]:
    """`ghcr.io/o/app:1.2` -> (`ghcr.io/o/app`, `1.2`); digest-only or untagged gets a stand-in."""
    base, _, digest = ref.partition("@")
    if ":" in base.rsplit("/", 1)[-1]:
        name, tag = base.rsplit(":", 1)
    else:
        name, tag = base, ""
    return name, clean_version(tag or digest[:19] or "latest")


# A release tag (13.3.1, v2.4, 1.2.3.4), not latest/trixie/alpine or a digest stand-in
RELEASE_TAG = re.compile(r"^v?\d+(\.\d+){1,3}$")
UNVERSIONED = ("", "unknown", "(devel)")


def version_from_tag(docs: list[Doc], image: str, tag: str) -> list[Doc]:
    """Give the image's own Go binary the image's version when syft could not find one.

    A Go main module built with its version only in -ldflags (Grafana) has no version in its
    build info, so syft writes version UNKNOWN and a CPE with version `*`, and every CVE the
    product ever had matches (seen: 102 per Grafana image). syft's from-contents guess was
    wrong (v3.53.4 for Grafana 13.3.1). Narrow on purpose: only the main module
    (syft:metadata:mainModule) whose last path element is the image's own name
    (github.com/grafana/grafana in docker.io/grafana/grafana), and only for a release tag.
    The version, purl and CPE get the tag; a property says where it came from."""
    if not RELEASE_TAG.match(tag):
        return docs
    app = image.rsplit("/", 1)[-1].lower()
    out = []
    for d in docs:
        comps = []
        for c in d.get("components") or []:
            props = {p.get("name"): p.get("value") for p in c.get("properties") or []}
            name = str(c.get("name", ""))
            purl = str(c.get("purl", ""))
            if (
                purl.startswith("pkg:golang/")
                and str(c.get("version", "")).strip().lower() in UNVERSIONED
                and props.get("syft:metadata:mainModule") == name
                and name.rsplit("/", 1)[-1].lower() == app
            ):
                base, q, qual = purl.partition("?")
                cpe = str(c.get("cpe", ""))
                parts = cpe.split(":")
                if len(parts) > 5 and parts[5] in ("*", "UNKNOWN", ""):
                    parts[5] = tag
                    cpe = ":".join(parts)
                c = {
                    **c,
                    "version": tag,
                    "purl": base.split("@", 1)[0] + "@" + tag + q + qual,
                    **({"cpe": cpe} if cpe else {}),
                    "properties": [
                        *(c.get("properties") or []),
                        {"name": "vulnflow:version-from", "value": "image-tag"},
                    ],
                }
            comps.append(c)
        out.append({**d, "components": comps})
    return out


def is_podman_shim(docker: str) -> bool:
    """podman-docker installs a `docker` that runs podman; its images are podman's."""
    code, out, _ = run([docker, "--version"], timeout=30)
    return code == 0 and "podman" in out.lower()


def rootless_podman_users() -> list[pwd.struct_passwd]:
    """Users with running rootless podman containers: the non-root owners of conmon
    processes. Only root can act for them, and only on Linux."""
    if sys.platform != "linux" or os.geteuid() != 0:
        return []
    uids = set()
    for proc in Path("/proc").iterdir():
        try:
            if not proc.name.isdigit() or (proc / "comm").read_text().strip() != "conmon":
                continue
            for line in (proc / "status").read_text().splitlines():
                if line.startswith("Uid:"):
                    uids.add(int(line.split()[1]))
        except (OSError, ValueError, IndexError):
            continue  # the process ended, or isn't ours to read
    users = []
    for uid in sorted(uids - {0}):
        try:
            users.append(pwd.getpwuid(uid))
        except KeyError:
            continue
    return users


def as_user(pw: pwd.struct_passwd) -> dict[str, Any]:
    """run() keywords for running a tool as pw (rootless podman needs its runtime dir)."""
    env = {
        **os.environ,
        "PATH": _all_path(),
        "HOME": pw.pw_dir,
        "USER": pw.pw_name,
        "XDG_RUNTIME_DIR": f"/run/user/{pw.pw_uid}",
    }
    return {"user": pw.pw_uid, "group": pw.pw_gid, "extra_groups": [], "env": env, "cwd": "/"}


def container_sources() -> list[tuple[str, str, dict[str, Any]]]:
    """(source, runtime, run() keywords): docker, root's podman and each user's rootless
    podman (source podman@<user>)."""
    sources: list[tuple[str, str, dict[str, Any]]] = []
    docker, podman = which("docker"), which("podman")
    if docker and not (podman and is_podman_shim(docker)):
        sources.append(("docker", docker, {}))
    if podman:
        sources.append(("podman", podman, {}))
        sources += [(f"podman@{pw.pw_name}", podman, as_user(pw)) for pw in rootless_podman_users()]
    if not sources:
        raise ScanError("neither docker nor podman is installed")
    return sources


def list_containers(exe: str, kw: dict[str, Any]) -> list[tuple[str, str]]:
    """(container ID as `ps` shows it, image name) of the running containers, runner job
    containers left out."""
    fmt = "{{.ID}}\t{{.Names}}\t{{.Image}}"
    code, out, err = run([exe, "ps", "--format", fmt], timeout=120, **kw)
    if code != 0:
        raise ScanError(f"ps failed ({code}): {err.strip()[:300]}")
    found: list[tuple[str, str]] = []
    for line in out.splitlines():
        cid, _, rest = line.strip().partition("\t")
        names, _, ref = rest.rpartition("\t")
        if cid and ref and not RUNNER_JOB_RE.search(names):
            found.append((cid, ref))
    return found


def running_images() -> tuple[list[tuple[str, str, str, str]], list[str]]:
    """(source, image, image ID, container) for every running container of docker, root's
    podman and each user's rootless podman, runner job containers left out; plus the errors
    of a source that could not be listed. source is "docker", "podman" or "podman@<user>".
    The image ID is the one the container runs, "" when it could not be read (then the name
    is scanned). Every container, not one per image name: collect_containers groups them
    by project, and one name can run two image IDs (a rollout, a moved tag)."""
    images: list[tuple[str, str, str, str]] = []
    errors: list[str] = []
    for source, exe, kw in container_sources():
        try:
            found = list_containers(exe, kw)
        except ScanError as e:
            errors.append(f"{source} {e}")
            continue
        ids = container_image_ids(exe, [cid for cid, _ in found], kw)
        images += [(source, ref, ids.get(cid, ""), cid) for cid, ref in found]
    return sorted(images), errors


def container_image_ids(exe: str, containers: list[str], kw: dict[str, Any]) -> dict[str, str]:
    """{container ID as `ps` shows it: the ID of the image it runs}. `ps` names the image by
    the reference the container was created from, and syft resolves that name again: when
    the tag has moved since (an image pinned `name:tag@sha256:...` whose local `tag` still
    points at an older pull, seen with golink on 2026-12-05, or a `pull` without recreating
    the container), syft scanned another image than the one that runs. {} when inspect
    fails: the names are scanned as before."""
    if not containers:
        return {}
    code, out, _ = run(
        [exe, "inspect", "--format", "{{.Id}}\t{{.Image}}", *containers], timeout=120, **kw
    )
    if code != 0:
        return {}
    full: dict[str, str] = {}
    for line in out.splitlines():
        cid, _, image = line.strip().partition("\t")
        if cid and IMAGE_ID_RE.match(image):
            full[cid] = image
    return {c: next((i for f, i in full.items() if f.startswith(c)), "") for c in containers}


# `docker ps` shows the image ID instead of a name once the container's image has lost its
# tag (rebuilt or retagged while the container ran) and was then removed (`docker system
# prune`); syft would try to pull the ID as a repository (seen 2026-11-25).
IMAGE_ID_RE = re.compile(r"^(?:sha256:)?[0-9a-f]{12}(?:[0-9a-f]{52})?$")


def scan_image(
    source: str, ref: str, image_id: str = "", files: PackageFiles | None = None
) -> list[Doc]:
    """The SBOM of the image a container runs: image_id when known (see container_image_ids), else
    the name ref. syft reads docker's and root's podman's images through their sockets; a
    user's rootless image is exported by that user as an OCI archive on stdout into a file
    of root's, which that user's syft then scans (root never parses an image a user made;
    syft is still root's own from ROOT_PATH). The archive is never a path podman has to
    open: rootless podman runs in the user's own mount namespace, which doesn't see the
    systemd unit's private /tmp and /var/tmp."""
    runtime, _, user = source.partition("@")
    if IMAGE_ID_RE.match(ref):
        raise ScanError(
            f"the container runs image {ref}, which has no name any more (rebuilt or "
            "retagged, then removed); recreate the container"
        )
    target = image_id or ref
    if not user:
        try:
            return syft(f"{runtime}:{target}", files=files)
        except ScanError as e:
            raise ScanError(f"{e}; {PODMAN_SOCKET_HINT}" if runtime == "podman" else str(e)) from e
    podman = which("podman")
    if not podman:
        raise ScanError("podman not installed")
    pw = pwd.getpwnam(user)
    if files is not None:  # its file list would be the user's syft's output
        files.error = "rootless podman: not judged yet"
    d = Path(tempfile.mkdtemp(prefix="vulnflow-agent-", dir=ARCHIVE_DIR))
    try:
        archive = d / "image.tar"
        argv = [podman, "image", "save", "--format", "oci-archive", target]
        with archive.open("wb") as fh:
            code, _, err = run(argv, timeout=1800, stdout_file=fh, **as_user(pw))
        if code != 0:
            raise ScanError(f"podman image save as {user} failed ({code}): {err.strip()[:300]}")
        for path in (d, archive):
            os.chown(path, pw.pw_uid, pw.pw_gid)
        return syft(f"oci-archive:{archive}", as_pw=pw)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def git_version(path: str) -> str:
    git = which("git")
    if not git:
        return "unknown"
    # as root, run git as the repository's owner: git refuses another user's repository
    # (CVE-2022-24765) and must not be told otherwise, its config can run programs
    kw: dict[str, Any] = {}
    if os.geteuid() == 0:
        try:
            uid = os.stat(path).st_uid
            if uid != 0:
                kw = as_user(pwd.getpwuid(uid))
        except (OSError, KeyError):
            return "unknown"
    code, out, _ = run([git, "-C", path, "describe", "--tags", "--always"], timeout=60, **kw)
    return clean_version(out) if code == 0 else "unknown"


# ------------------------------------------------------------------- crypto facts (#226)
# Host crypto facts for the post-quantum inventory (off unless the config has "crypto"):
# what the host's sshd offers and holds, and the certificates in the configured
# directories. They go into the host SBOM as CycloneDX 1.6 `cryptographic-asset`
# components. Dependency-Track 5.2.2 keeps the classifier but drops `cryptoProperties`,
# so whatever vulnflow reads is also in `vulnflow:crypto:*` properties, and each asset's
# name and version are unique (DT merges components by name, version, purl, CPE...).
# Read as the agent's user: nothing private is sent (a file with a private key in it is
# skipped whole), nothing connects anywhere.
CRYPTO_PREFIX = "vulnflow:crypto:"
CRYPTO_SPEC = (1, 6)  # cryptographic-asset and cryptoProperties are CycloneDX 1.6
CRYPTO_VALUE_MAX = 1000  # DT 5.2.2 keeps 1024 characters per property value
SSH_DIR = Path("/etc/ssh")
SSHD_PATHS = ("/usr/sbin/sshd", "/usr/local/sbin/sshd")  # never from PATH
SSHD_KEYS = ("kexalgorithms", "hostkeyalgorithms", "ciphers", "macs")
SSHD_INCLUDE_DEPTH = 8
OPENSSH_RE = re.compile(r"OpenSSH_([0-9][0-9A-Za-z.]*)")
SSH_KEY_TYPES = {  # host key type -> (algorithm, size in bits)
    "ssh-ed25519": ("Ed25519", 256),
    "ssh-ed448": ("Ed448", 456),
    "ecdsa-sha2-nistp256": ("ECDSA-P256", 256),
    "ecdsa-sha2-nistp384": ("ECDSA-P384", 384),
    "ecdsa-sha2-nistp521": ("ECDSA-P521", 521),
    "ssh-dss": ("DSA", 1024),
}
CERT_SUFFIXES = (".pem", ".crt", ".cer")
CERT_MAX = 200  # certificates per host
CERT_FILE_MAX = 256 * 1024  # bytes; a certificate (or a chain) is a few KB
CERT_DEPTH = 4  # directory levels below each configured directory
PEM_CERT_RE = re.compile(rb"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----")
X509_KEY_ALGORITHMS = {  # openssl's "Public Key Algorithm" -> ours
    "rsaencryption": "RSA",
    "rsassapss": "RSA-PSS",
    "id-ecpublickey": "EC",
    "ed25519": "Ed25519",
    "ed448": "Ed448",
    "dsaencryption": "DSA",
}


# CycloneDX 1.7's cryptography registry (cryptography-defs.json, lastUpdated 2025-03-22):
# curve names and algorithm families, so our properties use the names other CBOM tools
# use. The BOM itself stays 1.6 (`algorithmFamily` and `ellipticCurve` are 1.7 fields, and
# Dependency-Track 5.2.2 validates the BOM), so they go into vulnflow:crypto:family and
# vulnflow:crypto:curve. Only names that are unambiguous: an RSA or EC certificate key can
# be used by more than one family, so it gets none.
CDX_CURVES = {  # what openssl, ssh and our tables say (lower case) -> 1.7 curve name
    "p-256": "P-256", "p256": "P-256", "prime256v1": "P-256", "secp256r1": "P-256",
    "nistp256": "P-256", "p-384": "P-384", "p384": "P-384", "secp384r1": "P-384",
    "nistp384": "P-384", "p-521": "P-521", "p521": "P-521", "secp521r1": "P-521",
    "nistp521": "P-521",
    "secp256k1": "secp256k1",
    "brainpoolp256r1": "brainpoolP256r1", "brainpoolp384r1": "brainpoolP384r1",
    "brainpoolp512r1": "brainpoolP512r1",
    "x25519": "Curve25519", "curve25519": "Curve25519", "ed25519": "Ed25519",
    "x448": "Curve448", "curve448": "Curve448", "ed448": "Ed448",
}  # fmt: skip
CDX_FAMILIES = (  # (prefix of our lower-case name, 1.7 family); first match wins
    ("ml-dsa", "ML-DSA"), ("slh-dsa", "SLH-DSA"), ("x25519mlkem", "ML-KEM"),
    ("secp256r1mlkem", "ML-KEM"), ("secp384r1mlkem", "ML-KEM"), ("mlkem", "ML-KEM"),
    ("ml-kem", "ML-KEM"), ("ed25519", "EdDSA"), ("ed448", "EdDSA"), ("ecdsa", "ECDSA"),
    ("x25519", "ECDH"), ("x448", "ECDH"), ("rsa-pss", "RSASSA-PSS"), ("dsa", "DSA"),
)  # fmt: skip


def cdx_curve(name: str) -> str:
    """The CycloneDX 1.7 name of a curve ("" for one we don't know)."""
    low = name.strip().lower()
    for prefix in ("ecdsa-sha2-", "ecdsa-"):
        low = low.removeprefix(prefix)
    return CDX_CURVES.get(low, "")


def cdx_family(name: str) -> str:
    """The CycloneDX 1.7 algorithm family of one of our algorithm names, or ""."""
    low = name.strip().lower()
    return next((fam for prefix, fam in CDX_FAMILIES if low.startswith(prefix)), "")


def _crypto_props(values: list[tuple[str, Any]]) -> list[Doc]:
    out = []
    for k, v in values:
        if v in (None, ""):
            continue
        out.append({"name": CRYPTO_PREFIX + k, "value": str(v)[:CRYPTO_VALUE_MAX]})
    return out


def _ssh_string(blob: bytes, at: int) -> tuple[bytes, int]:
    if at + 4 > len(blob):
        raise ValueError("truncated key")
    end = at + 4 + int.from_bytes(blob[at : at + 4], "big")
    if end > len(blob):
        raise ValueError("truncated key")
    return blob[at + 4 : end], end


def ssh_public_key(line: str) -> Doc | None:
    """type, algorithm, size and the SHA256 fingerprint (as ssh-keygen -l prints it) of an
    OpenSSH public key line; None when it isn't one."""
    parts = line.split()
    if len(parts) < 2:
        return None
    try:
        blob = base64.b64decode(parts[1], validate=True)
        kind_b, at = _ssh_string(blob, 0)
        kind = kind_b.decode("ascii")
        if kind != parts[0]:
            return None
        if kind == "ssh-rsa":
            _e, at = _ssh_string(blob, at)
            n, _ = _ssh_string(blob, at)
            algorithm, size = "RSA", int.from_bytes(n, "big").bit_length()
        else:
            algorithm, size = SSH_KEY_TYPES.get(kind, (kind, 0))
    except (ValueError, UnicodeDecodeError):  # binascii.Error is a ValueError
        return None
    fp = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return {"type": kind, "algorithm": algorithm, "size": size, "fingerprint": f"SHA256:{fp}"}


_SSHD_LINE = re.compile(r"^(\S+?)(?:\s*=\s*|\s+)(.*)$")


def sshd_config(
    path: Path, found: Doc, notes: list[str], ssh_dir: Path = SSH_DIR, depth: int = 0
) -> bool:
    """The SSHD_KEYS set in sshd_config and its Includes, outside Match blocks, the first
    value winning as in sshd; False when the file can't be read."""
    if depth > SSHD_INCLUDE_DEPTH:
        notes.append(f"{path}: Include nested too deep")
        return True
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        notes.append(f"{path}: {e.strerror or e}")
        return False
    for raw in text.splitlines():
        line = raw.strip()
        m = _SSHD_LINE.match(line)
        if not m or line.startswith("#"):
            continue
        key, value = m.group(1).lower(), m.group(2).strip().strip('"')
        if key == "match":
            break  # the rest of this file is conditional
        if key == "include":
            for pattern in value.split():
                base = pattern if pattern.startswith("/") else str(ssh_dir / pattern)
                for inc in sorted(glob.glob(base)):
                    sshd_config(Path(inc), found, notes, ssh_dir, depth + 1)
        elif key in SSHD_KEYS and key not in found:
            found[key] = value
    return True


def openssh_version(sshd: str | None) -> str:
    """OpenSSH's version from `sshd -V` (9.x+) or else `ssh -V`; "" when neither says."""
    tries = [[sshd, "-V"]] if sshd else []
    ssh = which("ssh")
    if ssh:
        tries.append([ssh, "-V"])
    for argv in tries:
        try:
            _, out, err = run(argv, timeout=30)
        except ScanError:
            continue
        m = OPENSSH_RE.search(err + out)
        if m:
            return m.group(1)
    return ""


def ssh_facts(ssh_dir: Path = SSH_DIR) -> tuple[list[Doc], list[str]]:
    """The sshd's key exchange, host key, cipher and MAC settings (`sshd -T` when it works
    as this user, else sshd_config; "default" when unset) and its host keys (the .pub
    files, which anyone may read)."""
    if not ssh_dir.is_dir():
        return [], []
    comps: list[Doc] = []
    notes: list[str] = []
    for pub in sorted(ssh_dir.glob("ssh_host_*_key.pub")):
        try:
            key = ssh_public_key(pub.read_text(encoding="utf-8", errors="replace"))
        except OSError as e:
            notes.append(f"{pub}: {e.strerror or e}")
            continue
        if key is None:
            notes.append(f"{pub}: not an OpenSSH public key")
            continue
        comps.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": f"crypto:ssh-host-key:{key['fingerprint']}",
                "name": f"ssh-host-key:{key['type']}",
                "version": key["fingerprint"],
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {
                        "type": "public-key",
                        "id": key["fingerprint"],
                        "size": key["size"],
                        "format": key["type"],
                    },
                },
                "properties": _crypto_props(
                    [
                        ("kind", "ssh-host-key"),
                        ("algorithm", key["algorithm"]),
                        ("size", key["size"]),
                        ("location", str(pub)),
                        # SSH's RSA signatures (rsa-sha2-*) are PKCS #1 v1.5
                        (
                            "family",
                            "RSASSA-PKCS1"
                            if key["algorithm"] == "RSA"
                            else cdx_family(key["algorithm"]),
                        ),
                        (
                            "curve",
                            cdx_curve(key["algorithm"].split("-", 1)[-1]) or cdx_curve(key["algorithm"]),
                        ),
                    ]
                ),
            }
        )
    sshd = next((p for p in SSHD_PATHS if os.path.isfile(p) and os.access(p, os.X_OK)), None)
    found: Doc = {}
    source = ""
    if sshd:
        try:
            code, out, _ = run([sshd, "-T"], timeout=60, env={**os.environ, "LC_ALL": "C"})
        except ScanError:
            code, out = 1, ""
        if code == 0:
            source = "sshd -T"
            for line in out.splitlines():
                k, _, v = line.partition(" ")
                if k in SSHD_KEYS:
                    found[k] = v.strip()
    config = ssh_dir / "sshd_config"
    if not source and config.exists():
        if sshd_config(config, found, notes, ssh_dir):
            source = "sshd_config"
    if not (sshd or config.exists()):
        return comps, notes  # a client only: no server settings to report
    version = openssh_version(sshd)
    values = [(k, found.get(k) or ("default" if source else "")) for k in SSHD_KEYS]
    comps.append(
        {
            "type": "cryptographic-asset",
            "bom-ref": "crypto:ssh-server",
            "name": "ssh-server",
            "version": version or "unknown",
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {"type": "ssh", "version": "2"},
            },
            "properties": _crypto_props(
                [
                    ("kind", "ssh-server"),
                    ("source", source or "unreadable"),
                    ("openssh", version),
                    *values,
                ]
            ),
        }
    )
    return comps, notes


SSH_CLIENT_HOST = "vulnflow-agent.invalid"  # ssh -G only evaluates the config for it


def ssh_client_facts() -> tuple[list[Doc], list[str]]:
    """The SSH client's effective KexAlgorithms, HostKeyAlgorithms, Ciphers and MACs for
    this user (`ssh -G`: the config is evaluated for a made-up host, nothing connects).
    That protects what this machine sends out: on a laptop it matters more than an sshd."""
    ssh = which("ssh")
    if not ssh:
        return [], []
    env = {**os.environ, "PATH": search_path(), "LC_ALL": "C"}
    code, out, err = run([ssh, "-G", SSH_CLIENT_HOST], timeout=30, env=env)
    if code != 0:
        return [], [f"ssh -G failed ({code}): {err.strip()[:200]}"]
    found: Doc = {}
    for line in out.splitlines():
        k, _, v = line.partition(" ")
        if k in SSHD_KEYS and k not in found:
            found[k] = v.strip()
    version = openssh_version(None)
    return [
        {
            "type": "cryptographic-asset",
            "bom-ref": "crypto:ssh-client",
            "name": "ssh-client",
            "version": version or "unknown",
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {"type": "ssh", "version": "2"},
            },
            "properties": _crypto_props(
                [("kind", "ssh-client"), ("source", "ssh -G"), ("openssh", version)]
                + [(k, found.get(k, "")) for k in SSHD_KEYS]
            ),
        }
    ], []


def cert_files(dirs: list[str]) -> tuple[list[Path], list[str]]:
    """Candidate certificate files under the configured directories: .pem/.crt/.cer, never
    a name with "key" in it, at most CERT_DEPTH levels down, in a stable order."""
    files: list[Path] = []
    notes: list[str] = []
    for d in dirs:
        root = Path(d)
        if not root.is_dir():
            user = pwd.getpwuid(os.geteuid()).pw_name
            notes.append(f"{d}: not a directory (or not readable by {user})")
            continue

        def failed(e: OSError) -> None:
            notes.append(f"{e.filename}: {e.strerror or e}")

        for here, subdirs, names in os.walk(root, onerror=failed):
            if len(Path(here).relative_to(root).parts) >= CERT_DEPTH:
                subdirs[:] = []
            subdirs.sort()
            for name in sorted(names):
                low = name.lower()
                if low.endswith(CERT_SUFFIXES) and "key" not in low:
                    files.append(Path(here) / name)
    return files, notes


def cert_der(data: bytes) -> bytes | None:
    """The first certificate in a PEM file (or the file itself when it is DER); None for a
    file with a private key in it (never read further) or without a certificate."""
    if b"PRIVATE KEY" in data:
        return None
    m = PEM_CERT_RE.search(data)
    if m:
        try:
            return base64.b64decode(re.sub(rb"\s+", b"", m.group(1)), validate=True)
        except ValueError:
            return None
    return data if data[:1] == b"\x30" else None


def _x509_time(s: str) -> str:
    try:
        parsed = time.strptime(" ".join(s.split()), "%b %d %H:%M:%S %Y GMT")
    except ValueError:
        return ""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", parsed)


def _first(pattern: str, text: str) -> str:
    m = re.search(pattern, text, re.MULTILINE)
    return m.group(1).strip() if m else ""


def parse_x509_text(text: str) -> Doc:
    """The fields we keep from `openssl x509 -noout -text` (OpenSSL 1.1/3.x and LibreSSL)."""
    subject = _first(r"^\s*Subject:[ \t]*(.*)$", text)
    raw_alg = _first(r"^\s*Public Key Algorithm:\s*(\S+)", text)
    bits = _first(r"Public-Key:\s*\((\d+) bit\)", text)
    return {
        "subject": subject,
        "cn": _first(r"CN\s*=\s*([^,/]+)", subject),
        "issuer": _first(r"^\s*Issuer:[ \t]*(.*)$", text),
        "not_before": _x509_time(_first(r"^\s*Not Before\s*:\s*(.*)$", text)),
        "not_after": _x509_time(_first(r"^\s*Not After\s*:\s*(.*)$", text)),
        "signature": _first(r"^\s*Signature Algorithm:\s*(\S+)", text),
        "algorithm": X509_KEY_ALGORITHMS.get(raw_alg.lower(), raw_alg),
        "size": int(bits) if bits else 0,
        "curve": _first(r"^\s*NIST CURVE:\s*(\S+)", text) or _first(r"^\s*ASN1 OID:\s*(\S+)", text),
    }


def cert_component(fp: str, info: Doc, paths: list[str]) -> Doc:
    name = info["cn"] or info["subject"] or fp[:16]
    cert = {
        k: v
        for k, v in (
            ("subjectName", info["subject"]),
            ("issuerName", info["issuer"]),
            ("notValidBefore", info["not_before"]),
            ("notValidAfter", info["not_after"]),
            ("certificateFormat", "X.509"),
        )
        if v
    }
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto:cert:{fp}",
        "name": f"x509:{name}",
        "version": f"sha256:{fp[:16]}",
        "cryptoProperties": {"assetType": "certificate", "certificateProperties": cert},
        "properties": _crypto_props(
            [
                ("kind", "certificate"),
                ("algorithm", info["algorithm"]),
                ("size", info["size"] or ""),
                ("curve", cdx_curve(info["curve"]) or info["curve"] or cdx_curve(info["algorithm"])),
                ("family", cdx_family(info["algorithm"])),
                ("signature", info["signature"]),
                ("not-after", info["not_after"]),
                ("issuer", info["issuer"]),
                ("fingerprint", f"sha256:{fp}"),
                ("location", ", ".join(paths)),
            ]
        ),
    }


def cert_facts(dirs: list[str]) -> tuple[list[Doc], list[str]]:
    """One component per distinct certificate (the first one in each file) under dirs."""
    if not dirs:
        return [], []
    openssl = which("openssl")
    if not openssl:
        return [], ["certificates: openssl not found"]
    files, notes = cert_files(dirs)
    seen: dict[str, list[str]] = {}
    infos: dict[str, Doc] = {}
    skipped_keys = 0
    env = {**os.environ, "PATH": search_path(), "LC_ALL": "C"}
    for f in files:
        try:
            if f.stat().st_size > CERT_FILE_MAX:
                continue
            data = f.read_bytes()
        except OSError as e:
            notes.append(f"{f}: {e.strerror or e}")
            continue
        if b"PRIVATE KEY" in data:
            skipped_keys += 1
            continue
        der = cert_der(data)
        if der is None:
            continue
        fp = hashlib.sha256(der).hexdigest()
        if fp in seen:
            seen[fp].append(str(f))
            continue
        if len(infos) >= CERT_MAX:
            notes.append(f"certificates: stopped at {CERT_MAX}")
            break
        pem = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"
        code, out, err = run([openssl, "x509", "-noout", "-text"], timeout=30, env=env, input=pem)
        if code != 0:
            notes.append(f"{f}: openssl x509 failed: {err.strip()[:200]}")
            continue
        seen[fp] = [str(f)]
        infos[fp] = parse_x509_text(out)
    if skipped_keys:
        notes.append(f"certificates: {skipped_keys} file(s) with a private key skipped")
    return [cert_component(fp, infos[fp], seen[fp]) for fp in infos], notes


# TLS listeners on this host (`tls_ports`, off by default): one handshake per port to
# 127.0.0.1, never another address, offering the hybrid groups first. The server picks one
# when it can (OpenSSL 3.5 and later do by default), so the negotiated group answers "does
# it offer a PQ key exchange". All three standard hybrids are offered: a listener kept to the
# NIST curves has only the last two. No request is sent: stdin is empty, s_client closes
# after the handshake. A client that doesn't know every hybrid offers X25519MLKEM768 alone;
# OpenSSL before 3.5 can't offer that either, then the handshake runs without it and the
# answer is "unknown".
TLS_PQ_GROUP = "X25519MLKEM768"
TLS_CLASSICAL = ("X25519", "P-256", "P-384")
TLS_OFFERS = (  # tried in order until this host's openssl accepts one
    (TLS_PQ_GROUP, "SecP256r1MLKEM768", "SecP384r1MLKEM1024", *TLS_CLASSICAL),
    (TLS_PQ_GROUP, *TLS_CLASSICAL),
    TLS_CLASSICAL,
)
TLS_HOST = "127.0.0.1"
TLS_PORTS_MAX = 20
TLS_LINES = {  # s_client -brief (stderr) -> our key
    "Protocol version": "protocol",
    "Ciphersuite": "cipher",
    "Signature type": "signature",
    "Negotiated TLS1.3 group": "group",  # a KEM group (OpenSSL 3.5)
    "Server Temp Key": "temp-key",  # classical: "X25519, 253 bits", "ECDH, secp384r1, 384 bits"
    "Peer Temp Key": "temp-key",  # the same line in OpenSSL 3.5
}


def parse_s_client(text: str) -> Doc:
    """The fields we keep from `openssl s_client -brief` (stderr)."""
    out: Doc = {}
    for line in text.splitlines():
        k, sep, v = line.partition(":")
        key = TLS_LINES.get(k.strip())
        if sep and key and key not in out:
            out[key] = v.strip()
    if not out.get("group") and out.get("temp-key"):
        parts = [p.strip() for p in out["temp-key"].split(",")]
        out["group"] = parts[1] if parts[0] == "ECDH" and len(parts) > 2 else parts[0]
    out.pop("temp-key", None)
    return out


def tls_handshake(openssl: str, port: int, groups: tuple[str, ...]) -> tuple[int, str]:
    env = {**os.environ, "PATH": search_path(), "LC_ALL": "C"}
    argv = [openssl, "s_client", "-connect", f"{TLS_HOST}:{port}", "-servername", "localhost"]
    argv += ["-brief", "-groups", ":".join(groups)]
    code, out, err = run(argv, timeout=20, env=env, input=b"")
    return code, err + out


def tls_facts(ports: list[int]) -> tuple[list[Doc], list[str]]:
    """One component per listener that completed a handshake on 127.0.0.1."""
    if not ports:
        return [], []
    openssl = which("openssl")
    if not openssl:
        return [], ["tls: openssl not found"]
    comps: list[Doc] = []
    notes: list[str] = []
    offer = 0  # index into TLS_OFFERS, kept for the next ports
    for port in ports[:TLS_PORTS_MAX]:
        code, text = tls_handshake(openssl, port, TLS_OFFERS[offer])
        while "SSL_CONF_cmd" in text and TLS_PQ_GROUP in text and offer + 1 < len(TLS_OFFERS):
            offer += 1  # this openssl doesn't know one of the groups
            if TLS_PQ_GROUP not in TLS_OFFERS[offer]:
                notes.append(f"tls: this host's openssl can't offer {TLS_PQ_GROUP} (needs OpenSSL 3.5)")
            code, text = tls_handshake(openssl, port, TLS_OFFERS[offer])
        info = parse_s_client(text)
        if code != 0 or not info.get("protocol"):
            last = (text.strip().splitlines() or [""])[-1]
            notes.append(f"tls: no handshake on {TLS_HOST}:{port}: {last[:160]}")
            continue
        group = info.get("group", "")
        pq = "yes" if "mlkem" in group.lower() else "no"
        if pq == "no" and TLS_PQ_GROUP not in TLS_OFFERS[offer]:
            pq = "unknown"
        comps.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": f"crypto:tls-server:{port}",
                "name": f"tls-server:{port}",
                "version": info["protocol"],
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {
                        "type": "tls",
                        "version": info["protocol"].removeprefix("TLSv"),
                    },
                },
                "properties": _crypto_props(
                    [
                        ("kind", "tls-server"),
                        ("port", port),
                        ("protocol", info["protocol"]),
                        ("group", group),
                        ("cipher", info.get("cipher", "")),
                        ("signature", info.get("signature", "")),
                        ("pq", pq),
                        # a curve negotiated as the group is always ECDH here
                        ("family", cdx_family(group) or ("ECDH" if cdx_curve(group) else "")),
                        ("curve", cdx_curve(group)),
                        ("source", "openssl s_client"),
                    ]
                ),
            }
        )
    if len(ports) > TLS_PORTS_MAX:
        notes.append(f"tls: stopped at {TLS_PORTS_MAX} ports")
    return comps, notes


CRYPTO_NOTES_MAX = 5


def add_crypto(sbom: Doc, spec: Doc) -> list[str]:
    """Add the host's crypto facts to its SBOM; problems are notes, never a failed upload."""
    comps: list[Doc] = []
    notes: list[str] = []
    collectors = (
        lambda: ssh_facts(),
        lambda: ssh_client_facts(),
        lambda: cert_facts(list(spec.get("cert_dirs") or [])),
        lambda: tls_facts([int(p) for p in spec.get("tls_ports") or []]),
    )
    for collect in collectors:
        try:
            c, n = collect()
        except (ScanError, OSError) as e:
            c, n = [], [str(e)]
        comps += c
        notes += n
    if comps:
        sbom["components"].extend(comps)
        if _spec_key(sbom) < CRYPTO_SPEC:
            sbom["specVersion"] = ".".join(str(x) for x in CRYPTO_SPEC)
    certs = sum(1 for c in comps if c["name"].startswith("x509:"))
    keys = sum(1 for c in comps if c["name"].startswith("ssh-host-key:"))
    sshd = next((c for c in comps if c["name"] == "ssh-server"), None)
    props = (sshd or {}).get("properties", [])
    src = next((p["value"] for p in props if p["name"] == CRYPTO_PREFIX + "source"), "") or "nowhere"
    client = "with" if any(c["name"] == "ssh-client" for c in comps) else "without"
    tls = sum(1 for c in comps if c["name"].startswith("tls-server:"))
    summary = (
        f"crypto: {keys} SSH host key(s), sshd settings from {src}, {client} SSH client "
        f"settings, {certs} certificate(s)"
    ) + (f", {tls} TLS listener(s)" if spec.get("tls_ports") else "")
    extra = [f"crypto: {n}" for n in notes[:CRYPTO_NOTES_MAX]]
    if len(notes) > CRYPTO_NOTES_MAX:
        extra.append(f"crypto: {len(notes) - CRYPTO_NOTES_MAX} more problem(s)")
    return [summary, *extra]


# ------------------------------------------------------------------------------ upload
class Result:
    def __init__(self, project: str, version: str, sbom: Doc, tags: list[str], scans: list[str]):
        self.project = project
        self.version = version
        self.sbom = sbom
        self.tags = tags
        self.scans = scans
        self.notes: list[str] = []


def upload(dt_url: str, key: str, r: Result, timeout: float = 120) -> str:
    body = {
        "projectName": r.project,
        "projectVersion": r.version,
        "autoCreate": True,
        "bom": base64.b64encode(json.dumps(r.sbom).encode()).decode(),
        "projectTags": [{"name": t} for t in r.tags],
    }
    req = urllib.request.Request(  # noqa: S310 - dt_url scheme checked in load_config
        dt_url.rstrip("/") + "/api/v1/bom",
        data=json.dumps(body).encode(),
        method="PUT",
        headers={"X-Api-Key": key, "Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return str((json.loads(resp.read() or b"{}") or {}).get("token", ""))
    except urllib.error.HTTPError as e:
        detail = e.read()[:200].decode("utf-8", "replace")
        raise ScanError(f"Dependency-Track answered HTTP {e.code}: {detail}") from e
    except (urllib.error.URLError, OSError) as e:
        raise ScanError(f"cannot reach Dependency-Track at {dt_url}: {e}") from e


# ------------------------------------------------------------------------------ driver
def collect_host(cfg: Doc) -> Result | None:
    hp = cfg.get("host_project")
    if not hp:
        return None
    docs: list[Doc] = []
    done: list[str] = []
    skipped: list[str] = []
    for scan in hp["scans"]:
        try:
            docs.extend(HOST_SCANS[scan](cfg))
            done.append(scan)
        except NothingToScan as e:
            skipped.append(f"{scan} ({e})")
    if not done:
        raise ScanError("no scan produced anything: " + "; ".join(skipped))
    sbom = merge_boms(docs)
    notes = [f"skipped {s}" for s in skipped]
    if cfg.get("govulncheck"):
        notes += go_check(cfg, docs, sbom)
    try:
        notes.append(f"carriers: {add_carriers(sbom)} bundled component(s) traced to a package")
    except ScanError as e:  # never a failed upload
        notes.append(f"carriers: {e}")
    if isinstance(cfg.get("crypto"), dict):
        notes += add_crypto(sbom, cfg["crypto"])
    agent = agent_component()
    if agent is not None:
        sbom["components"].append(agent)
    r = Result(hp["name"], hp.get("version") or os_version(), sbom, hp["tags"], done)
    r.notes = notes
    return r


def go_check(cfg: Doc, docs: list[Doc], sbom: Doc) -> list[str]:
    """Go reachability for the host SBOM; a failure is a note, never a failed upload."""
    exe = str(cfg["govulncheck"])
    if not os.path.isfile(exe) or not os.access(exe, os.X_OK):
        return [f"govulncheck {exe} not found"]
    try:
        db = govulndb(cache_dir(), time.time())
    except ScanError as e:
        return [str(e)]
    verdicts, notes = go_reachability(docs, exe, db)
    n = add_go_reachability(sbom, verdicts)
    return [f"govulncheck: {n} Go module(s) checked", *notes]


def collect_containers(cfg: Doc) -> tuple[list[Result], list[str]]:
    spec = cfg.get("containers")
    if not spec:
        return [], []
    results: list[Result] = []
    images, problems = running_images()
    errors = [f"containers on {cfg.get('host')}: {p}" for p in problems]
    state = load_loaded() if LOADED_STATE.is_file() else None  # the sampler's (Linux)
    # One project per image name and tag (split_image) and host, and the upload replaces
    # its whole inventory: every image that runs under it must be in it (security audit
    # 2026-12-08, finding 2). Usually that's one image ID; during a rollout or after a
    # moved tag it can be two, and then both are scanned and merged.
    projects: dict[tuple[str, str], dict[tuple[str, str], list[tuple[str, str, str]]]] = {}
    for source, ref, image_id, cid in images:
        runs = projects.setdefault(split_image(ref), {})
        runs.setdefault((source, image_id or ref), []).append((ref, image_id, cid))
    for (name, version), distinct in sorted(projects.items()):
        single = len(distinct) == 1
        files = PackageFiles() if state is not None and single else None
        docs: list[Doc] = []
        try:
            for (source, _), runs in sorted(distinct.items()):
                ref, image_id, _ = runs[0]
                docs += no_kernel_packages(scan_image(source, ref, image_id, files))
            docs = version_from_tag(docs, name, version)
        except ScanError as e:
            errors.append(f"container:{name}: {e}")
            continue
        sbom = merge_boms(docs)
        labels = image_status(docs)
        if labels is not None:
            sbom["components"].append(labels)
        r = Result(
            f"container:{name}", project_version(version, cfg), sbom, spec["tags"], ["containers"]
        )
        if not single:
            # the verdicts below are about one image's files; with two they wait for the
            # rollout to end (the merged inventory above is still uploaded)
            r.notes.append(
                f"{len(distinct)} different images run as {name}:{version}: govulncheck and "
                "the loaded check wait until one does"
            )
            results.append(r)
            continue
        (source, _), runs = next(iter(distinct.items()))
        if cfg.get("govulncheck"):  # a failure is a note, never a failed upload
            r.notes = container_go_check(cfg, source, [cid for _, _, cid in runs], docs, sbom)
        if state is not None and files is not None:
            loaded, note = loaded_component(files, runs[0][1], state)
            if loaded is not None:
                sbom["components"].append(loaded)
            r.notes.append(note)
        results.append(r)
    return results, errors


def govulncheck_runner(exe: str) -> tuple[str, dict[str, Any]]:
    """(govulncheck, run() keywords). As a user: itself. As root never root: `nobody` when
    root may trust the binary, else the user who could replace it (that user's tool, like
    user_tool); a root-owned one that others can write is refused."""
    if not os.path.isfile(exe) or not os.access(exe, os.X_OK):
        raise ScanError(f"govulncheck {exe} not found")
    if os.geteuid() != 0:
        return exe, {}
    try:
        uid = _untrusted_by(exe)
    except OSError as e:
        raise ScanError(f"cannot check {exe}: {e}") from e
    if uid == 0:
        raise ScanError(f"{exe} or a directory above it is writable by others; not running it")
    try:
        pw = pwd.getpwnam("nobody") if uid is None else pwd.getpwuid(uid)
    except KeyError as e:
        raise ScanError(f"no user to run govulncheck as: {e}") from e
    return exe, as_user(pw)


def container_changes(exe: str, cid: str, kw: dict[str, Any] | None = None) -> dict[str, str]:
    """{path: A, C or D}: paths added, changed or deleted in the container's writable layer
    (`docker diff`, podman's too). C includes a change of owner or mode only (forgejo's
    startup chowns its binary). kw: run() keywords (the rootless container's user)."""
    code, out, err = run([exe, "diff", cid], timeout=120, **dict(kw or {}))
    if code != 0:
        raise ScanError(f"diff of container {cid} failed ({code}): {err.strip()[:200]}")
    return {line[2:].strip(): line[0] for line in out.splitlines() if line[:2] in ("A ", "C ", "D ")}


def extract_one(tar: Path, dest: Path) -> None:
    """The data of the tar's one regular file into dest; anything else is refused. Member
    names are never used as paths."""
    import tarfile

    try:
        with tarfile.open(str(tar), "r:") as tf:
            members = [m for m in tf.getmembers() if m.isfile()]
            if len(members) != 1 or members[0].size > GO_BINARY_MAX_BYTES:
                raise ScanError("not one regular file of at most 512 MB")
            src = tf.extractfile(members[0])
            if src is None:
                raise ScanError("no data")
            with src, dest.open("wb") as out:
                shutil.copyfileobj(src, out)
    except tarfile.TarError as e:
        raise ScanError(str(e)) from e
    os.chmod(dest, 0o644)  # read by govulncheck's user; the directory is 711 or theirs


def copy_out(
    exe: str,
    cid: str,
    path: str,
    dest: Path,
    follow: bool = True,
    pw: pwd.struct_passwd | None = None,
    work: Path | None = None,
) -> None:
    """One file of a running container, by its path in the image, to dest: `docker cp -L`
    writes a tar to stdout (into a file of ours); only its one regular file is read, by its
    data (extract_one). follow: -L, follow a symlink in the container; podman's cp has no
    -L (5.4.2: "unknown shorthand flag", seen 2026-12-08), and a symlink it sends is not
    one regular file, so that binary counts as unscanned.

    pw: a rootless container's user. podman cp then runs as them, and so does the tar's
    reading: this script with --extract-one under root's own python (root never parses
    what a user made, as in scan_image). The tar is created in `work`, root's own
    directory (never one the user can write: a symlink planted there would have root
    write through it), and handed to the user by descriptor; dest is in their directory."""
    tar = (work or dest.parent) / (dest.name + ".tar")
    kw = as_user(pw) if pw is not None else {}
    try:
        fd = os.open(str(tar), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as fh:
            if pw is not None:
                os.fchown(fh.fileno(), pw.pw_uid, pw.pw_gid)
            argv = [exe, "cp", *(["-L"] if follow else []), f"{cid}:{path}", "-"]
            code, _, err = run(argv, timeout=600, stdout_file=fh, **kw)
        if code != 0:
            raise ScanError(f"cp {path} failed ({code}): {err.strip()[:200]}")
        if pw is None:
            try:
                extract_one(tar, dest)
            except ScanError as e:
                raise ScanError(f"cp {path}: {e}") from e
            return
        python = sys.executable
        if not python or not _root_safe(python):
            raise ScanError(f"cp {path}: no python root can trust to run as {pw.pw_name}")
        argv = [python, "-I", str(Path(__file__).resolve()), "--extract-one", str(tar), str(dest)]
        code, _, err = run(argv, timeout=600, **as_user(pw))
        if code != 0:
            raise ScanError(f"cp {path}: {err.strip()[-200:] or f'exit {code}'}")
    finally:
        tar.unlink(missing_ok=True)


def container_go_check(cfg: Doc, source: str, cids: list[str], docs: list[Doc], sbom: Doc) -> list[str]:
    """Go reachability for a container image (#225): each Go binary syft found in the image
    is copied out of a running container of it and checked like the host's
    (go_reachability, add_go_reachability), never run.

    cids: every running container of this one image (collect_containers): the verdict goes
    on the image's project, so it must hold for all of them (security audit 2026-12-08,
    finding 2), and their writable layers can differ. A binary any of them added or
    deleted at runtime (container_changes) counts as unscanned. One a container changed is
    copied out of that container and counts only when its build info is the one syft found
    in the image (same_build: a change of owner or mode, not a new build); changed in more
    than one container, it counts as unscanned. Otherwise the copy comes from the first
    container: the others have the image's file. As root,
    govulncheck runs as `nobody` (govulncheck_runner) on copies in a directory only root
    can list.

    A rootless podman container (source podman@<user>, root instance only) is the user's:
    podman diff and cp, the tar's reading (copy_out) and govulncheck all run as that user,
    in a directory of theirs, so root never parses what the user made; govulncheck must be
    one root can trust (root's own, from a root-owned path)."""
    runtime, _, user = source.partition("@")
    if not cids or not all(cids):
        return ["govulncheck: no running container to copy the binaries from"]
    pw: pwd.struct_passwd | None = None
    try:
        exe, kw = govulncheck_runner(str(cfg["govulncheck"]))
        if user:
            if os.geteuid() != 0:
                raise ScanError("govulncheck: rootless podman needs the root instance")
            if _untrusted_by(exe) is not None:
                raise ScanError(f"govulncheck: {exe} is not root's; rootless podman not checked")
            pw = pwd.getpwnam(user)
            kw = as_user(pw)
        rt = which(runtime)
        if not rt:
            raise ScanError(f"{runtime} not found")
        diff_kw = as_user(pw) if pw is not None else None
        changes = {cid: container_changes(rt, cid, diff_kw) for cid in cids}
        old = os.umask(0o022)  # the database must be readable by govulncheck's user
        try:
            db = govulndb(cache_dir(), time.time())
        finally:
            os.umask(old)
    except (ScanError, KeyError, OSError) as e:
        return [str(e)]
    d = Path(tempfile.mkdtemp(prefix="vulnflow-go-", dir=ARCHIVE_DIR))
    try:
        os.chmod(d, 0o711)  # noqa: S103 - traversable, not listable: the copies' names only
        out = d
        if pw is not None:  # theirs for the copies they write; root's d holds the tars
            out = d / "user"
            out.mkdir(mode=0o700)
            os.chown(out, pw.pw_uid, pw.pw_gid)
        copies: dict[str, str] = {}

        def local(path: str) -> str:
            kinds = {cid: c[path] for cid, c in changes.items() if path in c}
            if "A" in kinds.values():
                raise ScanError("added in the running container, not the image's binary")
            if "D" in kinds.values():
                raise ScanError("deleted in the running container")
            if len(kinds) > 1:
                raise ScanError(f"changed in {len(kinds)} running containers")
            source_cid = next(iter(kinds), cids[0])  # the one that changed it, if one did
            dest = out / f"bin{len(copies)}"
            copy_out(rt, source_cid, path, dest, follow=runtime == "docker", pw=pw, work=d)
            copies[path] = str(dest)
            return str(dest)

        verify = {p for c in changes.values() for p, kind in c.items() if kind == "C"}
        verdicts, notes = go_reachability(docs, exe, db, local=local, run_kw=kw, verify=verify)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    n = add_go_reachability(sbom, verdicts)
    return [f"govulncheck: {n} Go module(s) checked in {len(copies)} binary(ies)", *notes]


# ------------------------------------------------------------ loaded libraries (#225)
# Which packages of an image a running container has loaded. The root sampler
# (`--sample`, vulnflow-agent-sample.timer, every 2 h) reads /proc/<pid>/maps of every
# container process and keeps, per image ID, the files mapped so far in LOADED_STATE.
# It needs nothing else: no syft, no copy out of the container, no key. The daily run maps
# those paths to packages with syft's file lists of the same scan (package_files) and adds
# a `vulnflow-loaded` data component to the image's SBOM (loaded_component). Whether a
# package counts as "not loaded" (7 days, 3 samples) is the server's call (holdback.py).
LOADED_STATE = Path("/var/lib/vulnflow-agent/loaded.json")
LOADED_FORMAT = 1
LOADED_KEEP_DAYS = 30  # an image no sample saw for this long is forgotten
LOADED_PATHS_MAX = 20000  # per image
LOADED_TRIGGER_DAYS = 7  # a path first seen after this long may bring a finding back
LOADED_COMPONENT = "vulnflow-loaded"
LOADED_PREFIX = "vulnflow:loaded:"
LOADED_VALUE_MAX = 1000  # DT 5.2.2 keeps 1024 characters per property value
CONTAINER_ID_RE = re.compile(r"[0-9a-f]{64}")
NOT_MAPPED = ("/dev/", "/proc/", "/sys/", "/memfd:")
ROOT_CONFIG = Path("/etc/vulnflow-agent-root/config.json")


# What the `vulnflow-loaded` component's never list means; the server (holdback.LOADED_RULE)
# ignores a list made by another rule. 2: OS packages only, none an on-demand program,
# module or plugin could load (PackageFiles.on_demand).
LOADED_RULE = "2"
# Only these are judged: a language package's shared library loads on import, and an app
# may import it only on the request that needs it (seen: DefectDojo's parsers).
OS_PURLS = ("pkg:deb/", "pkg:apk/", "pkg:rpm/")
EXEC_DIRS = ("/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/games/", "/usr/local/bin/",
             "/usr/local/sbin/")  # fmt: skip
MODULE_DIR_RE = re.compile(
    r"/(?:dist-packages|site-packages|lib-dynload|python3[0-9.]*|perl5?|ruby|gems|node_modules)/"
)
# Where the dynamic linker finds the libraries programs link (usrmerge-folded, _usr)
LIB_DIR_RE = re.compile(r"^/usr/(?:local/)?lib(?:32|64)?(?:/[a-z0-9_]+-linux-[a-z0-9_]+)?/[^/]+$")


def _shared_library(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name.endswith(".so") or ".so." in name


def _on_demand(path: str) -> bool:
    """Can something start loading libraries through this file at any moment, between
    samples? A program (also a helper under /usr/lib without an extension; no file modes
    in syft-json), a language module, or a shared object that isn't a linked `lib*` in a
    library directory (a plugin, an NSS/PAM module, the dynamic loader)."""
    name = path.rsplit("/", 1)[-1]
    if path.startswith(EXEC_DIRS) or MODULE_DIR_RE.search(path):
        return True
    if _shared_library(path):
        return not (name.startswith("lib") and LIB_DIR_RE.match(path))
    return path.startswith("/usr/lib/") and "." not in name


def purl_key(purl: str) -> str:
    """A package URL without qualifiers or subpath: `pkg:deb/debian/libssl3t64@3.5.1-1`."""
    return purl.split("?", 1)[0].split("#", 1)[0]


def _artifact_paths(a: Doc) -> set[str]:
    """A syft-json artifact's files, folded for usrmerge (_usr)."""
    listed = (a.get("metadata") or {}).get("files") if isinstance(a.get("metadata"), dict) else None
    return {
        _usr("/" + str(f.get("path") or "").lstrip("/"))
        for f in listed or []
        if isinstance(f, dict) and f.get("path")
    }


def package_files(doc: Doc) -> dict[str, set[str]]:
    """{purl: files} from syft-json for the OS packages (OS_PURLS) that ship a shared
    library: only for those does /proc/<pid>/maps say whether they are used (scripts and
    data are read, not mapped). Paths are folded for usrmerge (_usr)."""
    out: dict[str, set[str]] = {}
    for a in doc.get("artifacts") or []:
        if not isinstance(a, dict) or not str(a.get("purl") or "").startswith(OS_PURLS):
            continue
        paths = _artifact_paths(a)
        if any(_shared_library(x) for x in paths):
            out.setdefault(str(a["purl"]), set()).update(paths)
    return out


def package_graph(doc: Doc) -> tuple[dict[str, set[str]], dict[str, set[str]], bool]:
    """(on-demand files per purl (_on_demand), {purl: the purls that depend on it}, whether
    syft-json has any `dependency-of` relationship). syft (checked: v1.57.2, the dpkg, apk
    and rpm catalogers' dependency.Processor, syftjson's toRelationshipModel) writes them
    as parent = the package that provides, child = the package that depends on it."""
    purls: dict[str, str] = {}
    entries: dict[str, set[str]] = {}
    for a in doc.get("artifacts") or []:
        if not isinstance(a, dict) or not a.get("purl"):
            continue
        purl = str(a["purl"])
        if a.get("id"):
            purls[str(a["id"])] = purl
        found = {x for x in _artifact_paths(a) if _on_demand(x)}
        if found:
            entries.setdefault(purl, set()).update(found)
    needed_by: dict[str, set[str]] = {}
    any_dependency = False
    for r in doc.get("artifactRelationships") or []:
        if not isinstance(r, dict) or r.get("type") != "dependency-of":
            continue
        any_dependency = True
        parent, child = purls.get(str(r.get("parent"))), purls.get(str(r.get("child")))
        if parent and child and parent != child:
            needed_by.setdefault(parent, set()).add(child)
    return entries, needed_by, any_dependency


def _same_program(name: str, running: str) -> bool:
    """`python3` names the running `python3.11`, `/usr/bin/miniflux` the running `miniflux`."""
    name, running = name.rsplit("/", 1)[-1], running.rsplit("/", 1)[-1]
    rest = running[len(name) :] if name and running.startswith(name) else None
    return rest is not None and (rest == "" or re.fullmatch(r"[0-9.]+", rest) is not None)


def separate_healthcheck(hc: Any, programs: set[str]) -> str:
    """Why a container's HEALTHCHECK makes its image unjudged, "" when it doesn't: one that
    runs another program than the container's own (a shell, curl) loads libraries for a
    moment, between samples. `CMD <a program the container runs> ...` is fine; programs:
    the container's `.Path` and its processes' executables."""
    test = hc.get("Test") if isinstance(hc, dict) else None
    if not isinstance(test, list) or not test or test[0] == "NONE":
        return ""
    if test[0] == "CMD" and len(test) > 1:
        exe = str(test[1])
        if any(_same_program(exe, p) for p in programs if p):
            return ""
        return f"healthcheck runs {exe[:80]}"
    return f"healthcheck runs {' '.join(str(x) for x in test[1:])[:80] or test[0]}"


def mapped_paths(maps: str) -> set[str]:
    """The files in a /proc/<pid>/maps text, as the container sees them (checked on docker
    and podman, 2026-12-08: paths relative to the container's root), usrmerge-folded."""
    out = set()
    for line in maps.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 6 or not parts[5].startswith("/"):
            continue  # anonymous, [heap], [stack], [vdso]
        path = parts[5]
        if path.endswith(" (deleted)"):
            path = path[: -len(" (deleted)")]
        if not path.startswith(NOT_MAPPED):
            out.add(_usr(path))
    return out


def container_pids(ids: set[str], proc: Path = Path("/proc")) -> dict[str, list[int]]:
    """{container ID: its processes}, from each process's cgroup, which names the full ID
    (`docker-<id>.scope`, `libpod-<id>.scope`, rootless podman's too)."""
    out: dict[str, list[int]] = {}
    for d in proc.iterdir():
        if not d.name.isdigit():
            continue
        try:
            cgroup = (d / "cgroup").read_text()
        except OSError:
            continue  # the process ended
        for cid in CONTAINER_ID_RE.findall(cgroup):
            if cid in ids:
                out.setdefault(cid, []).append(int(d.name))
                break
    return out


def sample_containers() -> tuple[dict[str, tuple[str, Any, str]], list[str]]:
    """({full container ID: (image ID, healthcheck, .Path)}, errors) of every running
    container of every source."""
    found: dict[str, tuple[str, Any, str]] = {}
    errors: list[str] = []
    for source, exe, kw in container_sources():
        try:
            cids = [cid for cid, _ in list_containers(exe, kw)]
        except ScanError as e:
            errors.append(f"{source} {e}")
            continue
        if not cids:
            continue
        # docker's templates fail on a missing map key (a container without a healthcheck,
        # seen 2026-12-08), `index` doesn't; podman's .Config is a struct, which index can't
        # take
        hc = '(index .Config "Healthcheck")' if source == "docker" else ".Config.Healthcheck"
        fmt = "{{.Id}}\t{{.Image}}\t{{json " + hc + "}}\t{{.Path}}"
        code, out, err = run([exe, "inspect", "--format", fmt, *cids], timeout=120, **kw)
        if code != 0:
            errors.append(f"{source} inspect failed ({code}): {err.strip()[:300]}")
            continue
        for line in out.splitlines():
            parts = line.strip().split("\t")
            if len(parts) != 4 or not CONTAINER_ID_RE.fullmatch(parts[0]):
                continue
            try:
                check = json.loads(parts[2])
            except ValueError:
                check = {"Test": ["?"]}
            found[parts[0]] = (parts[1], check, parts[3])
    return found, errors


def load_loaded(path: Path | None = None) -> Doc:
    path = path or LOADED_STATE
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"format": LOADED_FORMAT, "images": {}}
    if not isinstance(doc, dict) or doc.get("format") != LOADED_FORMAT:
        return {"format": LOADED_FORMAT, "images": {}}
    if not isinstance(doc.get("images"), dict):
        doc["images"] = {}
    return doc


def record_sample(
    state: Doc,
    containers: dict[str, tuple[str, str]],
    seen: dict[str, set[str]],
    now: float,
) -> list[str]:
    """Add one sample to state: seen = {container ID: files its processes map}. Several
    containers of one image are one sample of it. Returns the images that were sampled for
    at least LOADED_TRIGGER_DAYS and mapped a file for the first time (a package that may
    have been held back is loaded now)."""
    images: dict[str, Doc] = state["images"]
    by_image: dict[str, set[str]] = {}
    unjudged: dict[str, str] = {}
    for cid, paths in seen.items():
        image, why = containers[cid]
        by_image.setdefault(image, set()).update(paths)
        if why:
            unjudged.setdefault(image, why)
    new_files = []
    for image, paths in by_image.items():
        e = images.setdefault(image, {"first": int(now), "samples": 0, "paths": {}})
        known: dict[str, int] = e["paths"]
        fresh = paths - known.keys()
        if fresh and e["samples"] and now - e["first"] >= LOADED_TRIGGER_DAYS * 86400:
            new_files.append(image)
        for x in paths:
            if x in known or len(known) < LOADED_PATHS_MAX:
                known[x] = int(now)
        e["samples"] += 1
        e["last"] = int(now)
        if image in unjudged and not e.get("unjudged"):
            e["unjudged"] = unjudged[image]  # for the image's life: it ran then
    for image in [i for i, e in images.items() if now - e.get("last", 0) > LOADED_KEEP_DAYS * 86400]:
        del images[image]
    return sorted(new_files)


def write_loaded(state: Doc, path: Path | None = None) -> None:
    """Root's file, readable by the user instance (which maps the paths to packages)."""
    path = path or LOADED_STATE
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o755)  # noqa: S103 - the user instance reads the file
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(state, fh, separators=(",", ":"))
    os.replace(tmp, path)


def sample(proc: Path = Path("/proc"), path: Path | None = None) -> int:
    """`--sample`: one sample of what the running containers have loaded (root only)."""
    if sys.platform != "linux" or os.geteuid() != 0:
        print("--sample runs as root on Linux (vulnflow-agent-sample.service)", file=sys.stderr)
        return 2
    try:
        containers, errors = sample_containers()
    except ScanError as e:
        print(f"  FAIL  {e}")
        return 1
    pids = container_pids(set(containers), proc)
    seen: dict[str, set[str]] = {}
    programs: dict[str, set[str]] = {}
    for cid, ps in pids.items():
        for pid in ps:
            try:
                maps = (proc / str(pid) / "maps").read_text(errors="replace")
            except OSError:
                continue  # ended, or a kernel thread
            seen.setdefault(cid, set()).update(mapped_paths(maps))
            try:  # the executable, as the container sees it (like maps)
                exe = os.readlink(str(proc / str(pid) / "exe"))
                programs.setdefault(cid, set()).add(exe.replace(" (deleted)", ""))
            except OSError:
                continue
    judged = {
        cid: (image, separate_healthcheck(check, {entry, *programs.get(cid, set())}))
        for cid, (image, check, entry) in containers.items()
    }
    state = load_loaded(path)
    new_files = record_sample(state, judged, seen, time.time())
    write_loaded(state, path)
    print(f"  ok    sampled {len(seen)} of {len(containers)} container(s)")
    if new_files:
        unit = "vulnflow-agent-root.service" if ROOT_CONFIG.exists() else "vulnflow-agent.service"
        code, _, err = run(["systemctl", "start", "--no-block", unit], timeout=60)
        what = "started" if code == 0 else f"could not start ({err.strip()[:200]})"
        print(f"  ok    {len(new_files)} image(s) loaded a file for the first time: {what} {unit}")
    for e in errors:
        print(f"  FAIL  {e}")
    return 1 if errors else 0


def _chunks(items: list[str], limit: int = LOADED_VALUE_MAX) -> list[str]:
    out: list[str] = []
    cur = ""
    for x in items:
        if cur and len(cur) + 1 + len(x) > limit:
            out.append(cur)
            cur = ""
        cur = f"{cur} {x}" if cur else x
    if cur:
        out.append(cur)
    return out


def loaded_component(files: PackageFiles, image_id: str, state: Doc) -> tuple[Doc | None, str]:
    """(the `vulnflow-loaded` data component, a note). Its properties: `window` =
    `<samples> <first sample day> <last sample day>`; then either `unjudged` (why) or
    `rule` (LOADED_RULE), `judged` (how many OS packages ship a shared library) and
    `never:<n>`, the purls (without qualifiers) of those none of whose files any sample saw
    mapped and that nothing could load on demand (PackageFiles.on_demand). No component
    before the first sample of the image."""
    e = (state.get("images") or {}).get(image_id) if image_id else None
    if not isinstance(e, dict) or not e.get("samples"):
        return None, "loaded: no sample of this image yet"

    def day(t: Any) -> str:
        return time.strftime("%Y-%m-%d", time.gmtime(int(t or 0)))

    props = [
        {
            "name": LOADED_PREFIX + "window",
            "value": f"{e['samples']} {day(e.get('first'))} {day(e.get('last'))}",
        }
    ]
    why = str(e.get("unjudged") or "") or files.error
    if why:
        props.append({"name": LOADED_PREFIX + "unjudged", "value": why[:LOADED_VALUE_MAX]})
        note = f"loaded: not judged ({why})"
    else:
        seen = set((e.get("paths") or {}).keys())
        unseen = [p for p, fs in files.packages.items() if not fs & seen]
        held = [p for p in unseen if not files.on_demand(p, seen)]
        never = sorted({purl_key(p) for p in held})
        props.append({"name": LOADED_PREFIX + "rule", "value": LOADED_RULE})
        props.append({"name": LOADED_PREFIX + "judged", "value": str(len(files.packages))})
        props += [
            {"name": f"{LOADED_PREFIX}never:{i}", "value": v} for i, v in enumerate(_chunks(never))
        ]
        n, judged = e["samples"], len(files.packages)
        note = f"loaded: {len(never)} of {judged} package(s) never seen loaded in {n} sample(s)"
        if len(unseen) > len(held):
            note += f", {len(unseen) - len(held)} more could load on demand"
    comp = {"type": "data", "bom-ref": LOADED_COMPONENT, "name": LOADED_COMPONENT, "properties": props}
    return comp, note


def project_version(tag: str, cfg: Doc) -> str:
    """A container project's version: the image tag and the host, `1.31.10-alpine+hetzner`.

    Dependency-Track knows a project by name and version only, so without the host the same
    image and tag on two hosts was one project: each upload replaced the other host's
    components, it was ranked with the context of whichever host created it, and only that
    host's key could write it until `dt-acl` ran. An image tag can't contain `+` (Docker
    allows [A-Za-z0-9_.-]), so the host part is unambiguous, as in semver build metadata.
    """
    host = str(cfg.get("host") or "")
    return f"{tag}+{host}" if host else tag


def collect_code(c: Doc) -> Result:
    docs = syft(f"dir:{c['path']}")
    return Result(
        c["name"], c.get("version") or git_version(c["path"]), merge_boms(docs), c["tags"], ["code"]
    )


def default_config_path() -> Path:
    env = os.environ.get("VULNFLOW_AGENT_CONFIG")
    if env:
        return Path(env)
    if sys.platform == "darwin":
        return Path.home() / ".config" / "vulnflow-agent" / "config.json"
    return Path("/etc/vulnflow-agent/config.json")


def load_config(path: Path) -> Doc:
    try:
        cfg = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise SystemExit(f"cannot read config {path}: {e}") from e
    if not isinstance(cfg, dict) or cfg.get("vulnflow_agent_config") != CONFIG_FORMAT:
        raise SystemExit(f"{path}: not a vulnflow agent config (format {CONFIG_FORMAT})")
    if not str(cfg.get("dt_url", "")).startswith(("https://", "http://")):
        raise SystemExit(f"{path}: dt_url must be an http(s) URL")
    for scan in (cfg.get("host_project") or {}).get("scans", []):
        if scan not in HOST_SCANS:
            raise SystemExit(f"{path}: unknown scan {scan!r}")
    if cfg.get("role", "user") not in ("user", "root"):
        raise SystemExit(f"{path}: role must be user or root")
    if cfg.get("govulncheck") and not str(cfg["govulncheck"]).startswith("/"):
        raise SystemExit(f"{path}: govulncheck must be an absolute path")
    crypto = cfg.get("crypto")
    if crypto is not None:
        dirs = crypto.get("cert_dirs") if isinstance(crypto, dict) else None
        if not isinstance(dirs, list) or not all(isinstance(d, str) and d.startswith("/") for d in dirs):
            raise SystemExit(f"{path}: crypto.cert_dirs must be a list of absolute paths")
        ports = crypto.get("tls_ports", [])
        if not isinstance(ports, list) or not all(
            isinstance(p, int) and not isinstance(p, bool) and 0 < p < 65536 for p in ports
        ):
            raise SystemExit(f"{path}: crypto.tls_ports must be a list of port numbers")
    return cfg


def check_role(cfg: Doc, path: Path, euid: int) -> None:
    """Only the containers-only root config runs as root; everything else as a user."""
    if cfg.get("role", "user") == "root":
        if euid != 0:
            raise SystemExit(f"{path} is for the root instance (vulnflow-agent-root.service)")
        if cfg.get("host_project") or cfg.get("code") or not cfg.get("containers"):
            raise SystemExit(f"{path}: the root instance scans only containers")
    elif euid == 0:
        raise SystemExit(
            f"{path}: not as root; run it as the user who installed the agent "
            "(User= in vulnflow-agent.service). Only config-root.json runs as root."
        )


def read_key(path: Path) -> str:
    try:
        key = path.read_text(encoding="utf-8").strip()
    except OSError as e:
        raise SystemExit(f"cannot read API key {path}: {e}") from e
    if not key:
        raise SystemExit(f"{path} is empty")
    if os.stat(path).st_mode & 0o077:
        print(f"  warn  {path} is readable by others; chmod 600 it", file=sys.stderr)
    return key


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vulnflow-agent", description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("--config", type=Path, default=None, help="default: see the module docstring")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="scan and report, upload nothing")
    mode.add_argument("--out", type=Path, help="write the SBOMs to this directory instead of uploading")
    # internal: copy_out runs this as a rootless container's user
    mode.add_argument("--extract-one", nargs=2, metavar=("TAR", "DEST"), help=argparse.SUPPRESS)
    mode.add_argument(
        "--sample",
        action="store_true",
        help="record which files the running containers have loaded (root, Linux; no config)",
    )
    a = ap.parse_args(argv)
    if a.sample:
        return sample()
    if a.extract_one:
        try:
            extract_one(Path(a.extract_one[0]), Path(a.extract_one[1]))
        except (ScanError, OSError) as e:
            print(e, file=sys.stderr)
            return 1
        return 0

    cfg_path = a.config or default_config_path()
    cfg = load_config(cfg_path)
    check_role(cfg, cfg_path, os.geteuid())
    key = "" if (a.dry_run or a.out) else read_key(cfg_path.parent / "key")
    failed = 0

    def deliver(r: Result) -> None:
        n = len(r.sbom["components"])
        extra = f"; {', '.join(r.notes)}" if r.notes else ""
        if a.dry_run:
            what = f"{n} components from {', '.join(r.scans)}{extra}"
            print(f"  plan  {r.project}@{r.version} {r.tags}: {what}")
            return
        if a.out:
            a.out.mkdir(parents=True, exist_ok=True)
            f = a.out / (re.sub(r"[^A-Za-z0-9._-]", "_", f"{r.project}@{r.version}") + ".json")
            f.write_text(json.dumps(r.sbom), encoding="utf-8")
            print(f"  wrote {f}: {n} components{extra}")
            return
        token = upload(cfg["dt_url"], key, r)
        what = f"{n} components from {', '.join(r.scans)}{extra}"
        print(f"  ok    {r.project}@{r.version}: {what} (token {token or '-'})")

    jobs: list[tuple[str, Any]] = [("host", lambda: collect_host(cfg))]
    jobs += [(c["name"], (lambda c=c: collect_code(c))) for c in cfg.get("code") or []]
    for label, job in jobs:
        try:
            r = job()
            if r is not None:
                deliver(r)
        except ScanError as e:
            failed += 1
            name = (cfg.get("host_project") or {}).get("name", label) if label == "host" else label
            print(f"  FAIL  {name}: {e}")
    try:
        images, errors = collect_containers(cfg)
    except ScanError as e:
        images, errors = [], [f"containers on {cfg.get('host')}: {e}"]
    for img in images:
        try:
            deliver(img)
        except ScanError as e:
            errors.append(f"{img.project}: {e}")
    for problem in errors:
        failed += 1
        print(f"  FAIL  {problem}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
