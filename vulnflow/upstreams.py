"""Upstream versions of the stacks vulnflow.sh installs: `python -m vulnflow check-updates`.

Each component has three versions:

    running   what this server runs: DD_REF / OPENCVE_REF in .env, the image tag of the
              running Dependency-Track apiserver container
    pinned    the reviewed version in the repository: DD_REF / OPENCVE_REF in .env.example,
              the image tag in stacks/dependency-track/docker-compose.yml, the valkey image
              in stacks/defectdojo/override.yml (pinned ahead of DD_REF; image variant and
              digest are not part of the version), SYFT_VERSION and CDXGEN_VERSION in
              deploy/forgejo/sbom.yml
    upstream  the newest GitHub release (no drafts or prereleases) that is at least
              COOLDOWN_DAYS old, the same wait as Dependabot (AGENTS.md "Cooldown")

and two possible actions:

    upstream > pinned   bump the pin in the repository. DD_REF and OPENCVE_REF by hand after
                        the checks in AGENTS.md ("Bootstrap invariants"); the DT images come
                        as a Dependabot PR.
    pinned > running    ./vulnflow.sh upgrade <component> (dump of its database, then deploy).

syft and cdxgen have no running version: they run in the CI of the repositories that copied
the workflow, so a bump has to be copied there too (Dependabot reads neither).

Releases younger than the cooldown are listed as information only. Upstream behaviour relied
on (checked 2026-11-24): GET https://api.github.com/repos/<repo>/releases returns
`tag_name`, `draft`, `prerelease`, `published_at` (ISO 8601, Z); DefectDojo tags `3.5.201`,
OpenCVE `v3.1.0`, Dependency-Track 5.x is released from DependencyTrack/dependency-track
next to a 4.x line (so only the pinned major is compared), Valkey tags `9.1.4` with parallel
8.x/9.0 lines and says "Upgrade urgency SECURITY" in the notes of security releases.
syft and cdxgen tag `v1.57.2` / `v13.10.0` (the workflow downloads from those tags).
Anonymous API use allows 60 requests an hour, six per run.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .net import Http, HttpError, Transport
from .versions import version_key

COOLDOWN_DAYS = 7
DT_COMPOSE = "stacks/dependency-track/docker-compose.yml"
DT_PROJECT = "vulnflow-dtrack"
DD_PROJECT = "defectdojo"
DD_OVERRIDE = "stacks/defectdojo/override.yml"
SBOM_WORKFLOW = "deploy/forgejo/sbom.yml"


@dataclass(frozen=True)
class Component:
    name: str  # vulnflow.sh upgrade <name>
    title: str
    repo: str  # GitHub owner/name
    same_major: bool  # compare only within the pinned major (parallel release lines)
    bump: str  # how a newer upstream release gets pinned
    deploy: str = ""  # how a pinned version reaches the server (default ./vulnflow.sh upgrade)
    workflow_key: str = ""  # pinned in SBOM_WORKFLOW under this key; nothing runs on the server

    @property
    def deploy_cmd(self) -> str:
        return self.deploy or f"./vulnflow.sh upgrade {self.name}"


_REF_BUMP = "in .env.example after the AGENTS.md checks"
COMPONENTS = (
    Component("dojo", "DefectDojo", "DefectDojo/django-DefectDojo", False, f"bump DD_REF {_REF_BUMP}"),
    Component("opencve", "OpenCVE", "opencve/opencve", False, f"bump OPENCVE_REF {_REF_BUMP}"),
    Component(
        "dtrack",
        "Dependency-Track",
        "DependencyTrack/dependency-track",
        True,
        "Dependabot PR to stacks/dependency-track",
    ),
    Component(
        "valkey",
        "Valkey (DefectDojo)",
        "valkey-io/valkey",
        True,
        f"bump the valkey image (tag and digest) in {DD_OVERRIDE} by hand",
        deploy="./vulnflow.sh dojo-up",
    ),
    Component(
        "syft",
        "syft (Forgejo workflow)",
        "anchore/syft",
        False,
        f"bump SYFT_VERSION in {SBOM_WORKFLOW} by hand, then update the repositories' copies",
        workflow_key="SYFT_VERSION",
    ),
    Component(
        "cdxgen",
        "cdxgen (Forgejo workflow)",
        "cdxgen/cdxgen",
        False,
        f"bump CDXGEN_VERSION and both sha256 in {SBOM_WORKFLOW} by hand, then update the "
        "repositories' copies",
        workflow_key="CDXGEN_VERSION",
    ),
)


@dataclass(frozen=True)
class Release:
    tag: str
    published: datetime


@dataclass
class Status:
    component: Component
    running: str
    pinned: str
    upstream: Release | None  # newest release past the cooldown
    waiting: Release | None  # newer release still in the cooldown
    error: str = ""

    def lines(self) -> list[str]:
        c = self.component
        running = "" if c.workflow_key else f"running {self.running or '?'}, "
        out = [f"{c.title}: {running}pinned {self.pinned or '?'}"]
        if self.error:
            out.append(f"  ERROR  release check failed: {self.error}")
        if self.upstream and _newer(self.upstream.tag, self.pinned):
            out.append(
                f"  UPDATE {self.upstream.tag} released {self.upstream.published:%Y-%m-%d}: {c.bump}"
            )
        if self.pinned and _newer(self.pinned, self.running):
            out.append(f"  READY  {self.pinned} is pinned: {c.deploy_cmd}")
        if self.waiting:
            until = self.waiting.published + timedelta(days=COOLDOWN_DAYS)
            out.append(f"  new    {self.waiting.tag} (cooldown until {until:%Y-%m-%d})")
        return out

    @property
    def actionable(self) -> bool:
        return bool(
            (self.upstream and _newer(self.upstream.tag, self.pinned))
            or (self.pinned and _newer(self.pinned, self.running))
        )


def _newer(a: str, b: str) -> bool:
    ka, kb = version_key(a), version_key(b)
    return ka is not None and kb is not None and ka > kb


def _major(v: str) -> int | None:
    k = version_key(v)
    return k[0][0] if k else None


def read_env_value(path: Path, key: str) -> str:
    """KEY's value in a dotenv file ("" when the file or key is missing); quotes stripped."""
    if not path.is_file():
        return ""
    for line in path.read_text().splitlines():
        m = re.fullmatch(rf"\s*{re.escape(key)}\s*=\s*(.*?)\s*", line)
        if m:
            return m.group(1).strip("'\"")
    return ""


def compose_image_tag(path: Path, image: str) -> str:
    """Tag of `image:` <image>:<tag>[@digest] in a compose file ("" if not found)."""
    if not path.is_file():
        return ""
    m = re.search(rf"^\s*image:\s*{re.escape(image)}:([^@\s]+)\S*\s*$", path.read_text(), re.M)
    return m.group(1) if m else ""


def workflow_version(path: Path, key: str) -> str:
    """The value of `KEY: <version>` in a workflow's env ("" if not found)."""
    if not path.is_file():
        return ""
    m = re.search(rf"^\s*{re.escape(key)}:\s*(v?\d[^\s#]*)", path.read_text(), re.M)
    return m.group(1) if m else ""


def image_tag(ref: str) -> str:
    """The tag of an image reference (registry/name:tag@sha256:...); "" without one."""
    ref = ref.split("@", 1)[0]
    last = ref.rsplit("/", 1)[-1]
    return last.rsplit(":", 1)[1] if ":" in last else ""


def image_version(tag: str) -> str:
    """The version part of an image tag: 9.1.4-alpine -> 9.1.4 (the variant is not a
    pre-release, which is what version_key would make of it)."""
    m = re.match(r"v?\d+(?:\.\d+)*", tag)
    return m.group(0) if m else ""


def running_dt_tag() -> str:
    """Image tag of the running Dependency-Track apiserver container ("" when not running)."""
    return running_tag(DT_PROJECT, "apiserver")


def running_tag(project: str, service: str) -> str:
    """Image tag of a running compose service's container ("" when not running)."""
    try:
        out = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [  # noqa: S607 - docker from PATH, as everywhere in vulnflow.sh
                "docker",
                "ps",
                "--filter",
                f"label=com.docker.compose.project={project}",
                "--filter",
                f"label=com.docker.compose.service={service}",
                "--format",
                "{{.Image}}",
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return image_tag(out.strip().splitlines()[0]) if out.strip() else ""


def releases(repo: str, transport: Transport | None = None) -> list[Release]:
    """Published, non-prerelease GitHub releases of owner/name, newest first."""
    http = Http(
        "https://api.github.com",
        headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"},
        transport=transport,
    )
    rows = http.get(f"/repos/{repo}/releases?per_page=50").json() or []
    out = []
    for r in rows:
        if r.get("draft") or r.get("prerelease") or not r.get("published_at"):
            continue
        tag = str(r.get("tag_name") or "")
        if version_key(tag) is None:
            continue
        published = datetime.fromisoformat(str(r["published_at"]).replace("Z", "+00:00"))
        out.append(Release(tag, published))
    return sorted(out, key=lambda x: version_key(x.tag) or ((), 0, ""), reverse=True)


def pick(
    rels: list[Release], pinned: str, same_major: bool, now: datetime
) -> tuple[Release | None, Release | None]:
    """(newest release past the cooldown, newer one still waiting) among rels."""
    major = _major(pinned)
    if same_major and major is not None:
        rels = [r for r in rels if _major(r.tag) == major]
    cutoff = now - timedelta(days=COOLDOWN_DAYS)
    ready = next((r for r in rels if r.published <= cutoff), None)
    waiting = next((r for r in rels if r.published > cutoff), None)
    if waiting and ready and not _newer(waiting.tag, ready.tag):
        waiting = None
    if waiting and pinned and not _newer(waiting.tag, pinned):
        waiting = None
    return ready, waiting


def check(
    root: Path,
    env_file: Path,
    transport: Transport | None = None,
    now: datetime | None = None,
    dt_running: str | None = None,
    valkey_running: str | None = None,
) -> list[Status]:
    now = now or datetime.now(UTC)
    example = root / ".env.example"
    compose = root / DT_COMPOSE
    versions = {
        "dojo": (read_env_value(env_file, "DD_REF"), read_env_value(example, "DD_REF")),
        "opencve": (
            read_env_value(env_file, "OPENCVE_REF"),
            read_env_value(example, "OPENCVE_REF"),
        ),
        "dtrack": (
            running_dt_tag() if dt_running is None else dt_running,
            compose_image_tag(compose, "ghcr.io/dependencytrack/apiserver"),
        ),
        "valkey": (
            image_version(
                running_tag(DD_PROJECT, "valkey") if valkey_running is None else valkey_running
            ),
            image_version(compose_image_tag(root / DD_OVERRIDE, "valkey/valkey")),
        ),
    }
    for c in COMPONENTS:
        if c.workflow_key:
            versions[c.name] = ("", workflow_version(root / SBOM_WORKFLOW, c.workflow_key))
    out = []
    for c in COMPONENTS:
        running, pinned = versions[c.name]
        if c.workflow_key and not pinned:  # else a renamed key would hide every update
            error = f"no {c.workflow_key} in {SBOM_WORKFLOW}"
            out.append(Status(c, running, pinned, None, None, error=error))
            continue
        try:
            ready, waiting = pick(releases(c.repo, transport), pinned, c.same_major, now)
        except (HttpError, OSError, ValueError) as e:
            out.append(Status(c, running, pinned, None, None, error=str(e)[:200]))
            continue
        out.append(Status(c, running, pinned, ready, waiting))
    return out


def report(statuses: list[Status]) -> str:
    lines = []
    for s in statuses:
        lines += s.lines()
    if not any(s.actionable or s.error for s in statuses):
        lines.append("Nothing to do.")
    return "\n".join(lines)


# --- ./vulnflow.sh upgrade auto: pinned vs running, per stack, offline -----------------
#
# The shell collects, for one stack, `docker compose config --format json` of the files in
# the repository (the pins) and "<service>\t<Config.Image>" of the stack's containers
# (`docker inspect`: compose creates a container with the image reference of its file, tag
# and digest, so a Dependabot digest bump counts too). DefectDojo and OpenCVE also have a
# reviewed ref in .env.example ahead of the one in .env. Nothing here asks the network.

STACK_REFS = {"dojo": "DD_REF", "opencve": "OPENCVE_REF"}


@dataclass(frozen=True)
class PlanLine:
    action: str  # "upgrade": ./vulnflow.sh upgrade auto deploys it; "manual": it must not
    stack: str
    what: str

    def __str__(self) -> str:
        return f"{self.action} {self.stack} {self.what}"


def pinned_images(compose_config: dict[str, object]) -> dict[str, str]:
    """{service: image} of `docker compose config --format json` (services without one: none)."""
    services = compose_config.get("services")
    if not isinstance(services, dict):
        return {}
    out = {}
    for name, svc in services.items():
        image = svc.get("image") if isinstance(svc, dict) else None
        if isinstance(image, str) and image:
            out[str(name)] = image
    return out


def running_images(text: str) -> dict[str, str]:
    """{service: image} from "<service>\\t<image>" lines (one per container)."""
    out = {}
    for line in text.splitlines():
        service, _, image = line.strip().partition("\t")
        if service and image:
            out[service] = image
    return out


def _postgres_major(ref: str) -> int | None:
    """The major version of a postgres image reference (postgres:18.7-alpine@sha256:... -> 18)."""
    base = ref.split("@", 1)[0]
    if ":" in base.rsplit("/", 1)[-1]:
        base = base.rsplit(":", 1)[0]
    if base.rsplit("/", 1)[-1] != "postgres":
        return None
    return _major(image_version(image_tag(ref)))


def upgrade_plan(
    stack: str,
    compose_config: dict[str, object],
    containers: str,
    env_file: Path,
    example: Path,
) -> list[PlanLine]:
    """What `upgrade auto` would change in one stack.

    A service counts only when it has a container (a stack or service that is not
    installed is left alone). A postgres image with another major version is "manual": its
    data directory does not start under the new major without a dump and restore, so the
    whole stack waits for a person.
    """
    out: list[PlanLine] = []
    key = STACK_REFS.get(stack)
    if key:
        cur, pin = read_env_value(env_file, key), read_env_value(example, key)
        # only forward: a version deployed by hand with --now stays until the pin passes it
        if cur and pin and _newer(pin, cur):
            out.append(PlanLine("upgrade", stack, f"{key} {cur} -> {pin}"))
    running = running_images(containers)
    for service, want in sorted(pinned_images(compose_config).items()):
        have = running.get(service)
        if have is None or have == want:
            continue
        old, new = _postgres_major(have), _postgres_major(want)
        if old is not None and new is not None and old != new:
            out.append(
                PlanLine(
                    "manual",
                    stack,
                    f"{service} postgres {old} -> {new}: a major upgrade needs a dump and "
                    "restore into a new volume (not done automatically)",
                )
            )
        else:
            out.append(PlanLine("upgrade", stack, f"{service} {have} -> {want}"))
    return out
