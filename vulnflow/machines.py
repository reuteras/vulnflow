"""Own machines, server side: agent bundles, and which hosts have stopped pushing.

The machines push. scripts/vulnflow-agent.py runs on each of them from a timer and uploads
its SBOMs to Dependency-Track over the tailnet; nothing connects to the machines. On the
vulnflow server this module turns machines.toml (not in git, like .env) into one
bundle per host for Ansible to copy:

    <out>/<host>/config.json       what to scan, project names and tags, DT URL, cpe_map
    <out>/<host>/config-root.json  only with containers_as = "root": the containers scan,
                                   for the second agent instance that runs as root
    <out>/<host>/key               that host's own Dependency-Track API key (mode 600)

The agent runs as the user who installs it (deploy/agent/install-linux.sh sets User= to
$SUDO_USER; on macOS a LaunchAgent). Only the containers scan of root's podman and other
users' rootless podman needs root; that part goes into config-root.json and the agent
refuses anything else as root.

Each host gets its own Dependency-Track team agent-<host> with only BOM_UPLOAD and
PROJECT_CREATION_UPLOAD: a stolen key can't read the portfolio, and revoking one machine
(`vulnflow agent-revoke <host>`) deletes that team and its keys.

Project names and tags (the owner is the team tag; DT applies tags when it creates the
project, so a later group/team change needs the tag fixed in the DT UI):
  host:<host>        team-<team>, kind-host or kind-laptop, group-<group>
  container:<image>  team-<containers_team>, kind-container, host-<host>
  code:<name>        team-<team>, kind-app, host-<host>
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .bootstrap import DT_AGENT_TEAM_PREFIX, DT_CI_TEAM_PREFIX
from .clients import DependencyTrack, DTProject
from .config import Inventory, Machine, Machines

AGENT_CONFIG_FORMAT = 1  # must match CONFIG_FORMAT in scripts/vulnflow-agent.py
HOST_KINDS = {"linux": "host", "macos": "laptop"}


def project_name(m: Machine) -> str:
    return f"host:{m.name}"


def host_scans(m: Machine) -> list[str]:
    return [s for s in m.scans if s != "containers"]


def agent_config(m: Machine, machines: Machines, inv: Inventory, dt_url: str) -> dict[str, Any]:
    """The agent config for one host (the JSON scripts/vulnflow-agent.py reads), for the
    instance that runs as the installing user: everything but a containers scan that
    containers_as = "root" hands to agent_root_config."""

    def tag(team: str) -> str:
        return inv.teams[team].dtrack_tag

    host_project = None
    if host_scans(m):
        tags = [tag(m.team), f"kind-{HOST_KINDS[m.kind]}"] + ([f"group-{m.group}"] if m.group else [])
        host_project = {
            "name": project_name(m),
            "version": m.version,
            "tags": tags,
            "scans": host_scans(m),
        }
    containers = None
    if "containers" in m.scans and m.containers_as == "user":
        containers = {"tags": [tag(m.containers_team), "kind-container", f"host-{m.name}"]}
    code = [
        {
            "name": f"code:{c.name}",
            "path": c.path,
            "version": c.version,
            "tags": [tag(c.team), "kind-app", f"host-{m.name}"],
        }
        for c in machines.code.values()
        if c.host == m.name
    ]
    return {
        "vulnflow_agent_config": AGENT_CONFIG_FORMAT,
        "role": "user",
        "host": m.name,
        "dt_url": dt_url,
        "host_project": host_project,
        "containers": containers,
        "code": code,
        "language_paths": m.language_paths,
        "cpe_map": machines.cpe_map,
        # older agents ignore it; the host project's scans and the containers scan use it
        **({"govulncheck": m.govulncheck} if m.govulncheck and (host_project or containers) else {}),
        # host crypto facts into the host project (#226 step 2); older agents ignore it
        **(
            {"crypto": {"cert_dirs": m.cert_dirs, "tls_ports": m.tls_ports}}
            if m.crypto and host_project
            else {}
        ),
    }


def agent_root_config(
    m: Machine, machines: Machines, inv: Inventory, dt_url: str
) -> dict[str, Any] | None:
    """config-root.json: only the containers scan, for the root instance; None unless
    containers_as = "root"."""
    if m.containers_as != "root" or "containers" not in m.scans:
        return None
    tags = [inv.teams[m.containers_team].dtrack_tag, "kind-container", f"host-{m.name}"]
    return {
        "vulnflow_agent_config": AGENT_CONFIG_FORMAT,
        "role": "root",
        "host": m.name,
        "dt_url": dt_url,
        "host_project": None,
        "containers": {"tags": tags},
        "code": [],
        "language_paths": [],
        "cpe_map": machines.cpe_map,
        # Go binaries in the images, copied out and checked as `nobody` (#225)
        **({"govulncheck": m.govulncheck} if m.govulncheck else {}),
    }


def agent_project(machines: Machines | None) -> Callable[[str, str], bool]:
    """Whether a project (name, version) is one of vulnflow's own agents': only on those do
    the properties the agent computes (govulncheck, Homebrew's `resolves`, loaded libraries)
    decide anything (go-reach, brew-backports, hold-back). Any other uploader (a CI
    pipeline, a GitHub release, a hand upload) writes whatever properties it likes, so
    there they are only claims (security audit 2026-12-08, finding 1).

    Why by name and not by the project's DT teams: DT 5.2.2 never serialises a project's
    teams (`Project.getAccessTeams` is `@JsonIgnore`); only the ACL endpoints show them, and
    those need ACCESS_MANAGEMENT, which no dt2dojo key may have (it can mint keys for any
    team). The names are acl_wanted's agent half, so the same projects portfolio access
    control lets only that host's agent write once they exist. A key with
    PROJECT_CREATION_UPLOAD could still create a new project with such a name; what a
    property decides therefore never leaves its own project (triage.sbom_claim: not
    carried to other versions, not copied to aliases), so that can only change a project
    the uploader made up. Without machines.toml nothing is trusted."""
    if machines is None:
        return lambda name, version: False
    wanted = list(acl_wanted(machines, []).values())  # agent teams only, no ci-<name>
    return lambda name, version: any(match(name, version) for match in wanted)


def acl_wanted(machines: Machines, ci_names: list[str]) -> dict[str, Callable[[str, str], bool]]:
    """The projects (name, version) each upload-only DT team may write once portfolio access
    control is on (bootstrap.dt_acl_sync): an agent's host project and code projects (every
    version), and with the containers scan its own container projects, version
    `<tag>+<host>` (the agent's project_version). A container version without a `+` is from
    an agent that predates per-host versions, when one image's project was shared by the
    hosts that ran it: those stay writable by every container-scanning host until they are
    retired. A CI pipeline's team ci-<name> the project <name> (deploy/forgejo/sbom.yml
    names it after the repository)."""
    want: dict[str, Callable[[str, str], bool]] = {}
    for m in machines.hosts.values():
        own = {project_name(m)} | {f"code:{c.name}" for c in machines.code.values() if c.host == m.name}
        containers = "containers" in m.scans

        def match(
            name: str,
            version: str,
            own: set[str] = own,
            containers: bool = containers,
            host: str = m.name,
        ) -> bool:
            if name in own:
                return True
            if not (containers and name.startswith("container:")):
                return False
            return version.endswith(f"+{host}") or "+" not in version

        want[f"{DT_AGENT_TEAM_PREFIX}{m.name}"] = match
    for name in ci_names:

        def same(project: str, version: str, name: str = name) -> bool:
            return project == name

        want[f"{DT_CI_TEAM_PREFIX}{name}"] = same
    return want


def bundle_dir(out: Path, host: str) -> Path:
    return out / host


def read_bundle_key(out: Path, host: str) -> str:
    f = bundle_dir(out, host) / "key"
    return f.read_text(encoding="utf-8").strip() if f.is_file() else ""


def write_bundle(
    out: Path, host: str, config: dict[str, Any], key: str, root_config: dict[str, Any] | None = None
) -> Path:
    """Write config.json, key and (when given) config-root.json; the directory and the
    files are private (700/600). A config-root.json the host no longer needs is removed."""
    d = bundle_dir(out, host)
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    d.chmod(0o700)
    files = [("config.json", json.dumps(config, indent=2) + "\n"), ("key", key + "\n")]
    if root_config is not None:
        files.append(("config-root.json", json.dumps(root_config, indent=2) + "\n"))
    else:
        (d / "config-root.json").unlink(missing_ok=True)
    for name, text in files:
        f = d / name
        f.touch(mode=0o600, exist_ok=True)
        f.chmod(0o600)
        f.write_text(text, encoding="utf-8")
    return d


def last_pushes(dt: DependencyTrack) -> dict[str, float]:
    """host project name -> newest lastBomImport (epoch s) over all its versions."""
    out: dict[str, float] = {}
    for kind in HOST_KINDS.values():
        for p in dt.projects_by_tag(f"kind-{kind}"):
            if p.last_bom_import is not None:
                out[p.name] = max(out.get(p.name, 0.0), p.last_bom_import)
    return out


AGENT = "vulnflow-agent"  # the agent's data component (agent_component); version = its hash
AGENT_FILE = Path(__file__).resolve().parent.parent / "scripts" / "vulnflow-agent.py"


def agent_hash(path: Path = AGENT_FILE) -> str:
    """This checkout's agent, as an agent reports itself (its agent_component); "" when the
    file isn't here (in a container)."""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()[:12]
    except OSError:
        return ""


def agent_notes(dt: DependencyTrack, machines: Machines, want: str) -> dict[str, str]:
    """host project name -> what is wrong with the host's agent; hosts whose agent is this
    checkout's are left out. One request per host. The hash is only compared, never shown:
    it is the uploader's claim."""
    newest: dict[str, DTProject] = {}
    for kind in HOST_KINDS.values():
        for p in dt.projects_by_tag(f"kind-{kind}"):
            old = newest.get(p.name)
            if p.last_bom_import and (old is None or p.last_bom_import > (old.last_bom_import or 0)):
                newest[p.name] = p
    out: dict[str, str] = {}
    for m in machines.hosts.values():
        name = project_name(m)
        project = newest.get(name)
        if project is None or not host_scans(m):
            continue
        try:
            found = dt.components_named(project.uuid, AGENT)
        except Exception as e:  # one host's lookup never hides the others
            print(f"  agent of {m.name}: {e}", file=sys.stderr)
            continue
        if not found:
            out[name] = "agent unknown (from before it reported itself: reinstall)"
        elif all(str(c.get("version") or "") != want for c in found):
            out[name] = "agent outdated (reinstall)"
    return out


def report(
    machines: Machines,
    pushes: dict[str, float] | None,
    *,
    stale_days: float,
    now: float | None = None,
    agents: dict[str, str] | None = None,
) -> int:
    """Print hosts by group with their last push and what is wrong with their agent
    (`agent_notes`); returns how many are stale or never pushed (0 when pushes is None, i.e.
    Dependency-Track was not asked). An old agent doesn't count as stale."""
    now = time.time() if now is None else now
    stale = 0
    order = [*machines.groups, ""]
    for g in order:
        members = [m for m in machines.hosts.values() if m.group == g]
        if not members:
            continue
        print(f"[{g or 'no group'}]")
        for m in members:
            what = ", ".join(m.scans) or "-"
            line = f"  {m.name:<20} {m.team:<8} {m.kind:<6} {what}"
            if pushes is None or not host_scans(m):
                print(line)
                continue
            seen = pushes.get(project_name(m))
            if seen is None:
                stale += 1
                print(f"{line}  STALE never pushed")
                continue
            age = (now - seen) / 86400
            flag = "STALE" if age > stale_days else "ok"
            stale += flag == "STALE"
            note = (agents or {}).get(project_name(m), "")
            print(f"{line}  {flag} last push {age:.1f} days ago{'; ' + note if note else ''}")
    for c in machines.code.values():
        print(f"  code:{c.name:<15} {c.team:<8} on {c.host}: {c.path}")
    return stale
