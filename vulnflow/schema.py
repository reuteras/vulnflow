"""JSON Schema for machines.toml (`vulnflow schema`), for editor completion and checks.

A TOML language server such as taplo (LazyVim's TOML extra, VS Code's Even Better TOML)
reads the `#:schema ./schemas/machines.schema.json` line at the top of machines.toml and
then completes keys, offers the allowed values (exposure, criticality, scans, teams, ...)
and marks typos while you type. Built from the same constants and the inventory's teams
as the parser in config.py; tests check that the committed schema is up to date.
"""

from __future__ import annotations

import json
from typing import Any

from .config import (
    _ACCESS_SOURCE_RE,
    _CPE_PAIR_RE,
    _CPE_PART_RE,
    _NAME_RE,
    _REPO_RE,
    ACCESS_GLOBAL,
    ACCESS_TEAM_ROLES,
    CONTAINERS_AS,
    CRITICALITIES,
    EXPOSURES,
    GITHUB_OIDC_ISSUER,
    INPUTS,
    MACHINE_KINDS,
    NEWS_KINDS,
    SCANS,
    TRIAGE_JUSTIFICATIONS,
    TRIAGE_MAX_DAYS,
    TRIAGE_RESPONSES,
    TRIAGE_STATES,
    Inventory,
)

EXPOSURE_HELP = {
    "internet": "reachable by anyone on the internet, before login",
    "external-auth": "reachable from outside, but only after login",
    "internal": "reachable from the internal network or user devices",
    "restricted": "segmented, admin-only, allow-listed (e.g. tailnet only)",
    "hostile-device": "runs on devices the organisation does not control",
}
INPUT_HELP = {
    "public": "anyone can supply input",
    "partner": "known external parties",
    "staff": "employees only",
}
CRITICALITY_HELP = {
    "critical": "harm to the public, customers or society",
    "high": "the organisation cannot do its core work",
    "normal": "everything else",
    "low": "test, sandbox, decommissioning",
}


def _enum(values: tuple[str, ...], helps: dict[str, str], what: str) -> dict[str, Any]:
    lines = "\n".join(f"- `{v}`: {helps[v]}" for v in values)
    desc = f"{what}. Empty = unknown.\n\n{lines}"
    return {"type": "string", "enum": [*values, ""], "description": desc}


def _s(description: str, **extra: Any) -> dict[str, Any]:
    """A string property with a description (and e.g. a pattern)."""
    return {"type": "string", **extra, "description": description}


def machines_schema(inv: Inventory) -> dict[str, Any]:
    teams = sorted(inv.teams)
    team = {"type": "string", "enum": teams, "description": "Owning team (inventory/inventory.toml)."}
    context = {
        "exposure": _enum(EXPOSURES, EXPOSURE_HELP, "Who can reach it (docs/exposure.md)"),
        "input": _enum(INPUTS, INPUT_HELP, "Who controls the input it parses"),
        "criticality": _enum(CRITICALITIES, CRITICALITY_HELP, "How much it matters"),
        "eol": {"type": "boolean", "description": "No more patches from upstream."},
        "certified": {"type": "boolean", "description": "Changes follow a certification cycle."},
        "vendor": {
            "type": "boolean",
            "description": "An appliance or vendor system: fixes come from the vendor (the weekly "
            "report's vendor section).",
        },
        "review": {
            "type": "string",
            "format": "date",
            "description": "eol/certified only: when the accepted risk is looked at again "
            "(YYYY-MM-DD); the weekly report flags it once passed.",
        },
    }
    context_entry = {"type": "object", "additionalProperties": False, "properties": context}
    machine = {
        "team": team,
        "kind": {"type": "string", "enum": list(MACHINE_KINDS), "description": "linux or macos."},
        "scans": {
            "type": "array",
            "items": {"type": "string", "enum": list(SCANS)},
            "description": "What the agent scans (default: system on linux; brew, languages, "
            "apps on macos).",
        },
        "language_paths": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Extra language tool directories, relative to $HOME.",
        },
        "containers_team": {**team, "description": "Owner of the container projects (default dev)."},
        "containers_as": {
            "type": "string",
            "enum": list(CONTAINERS_AS),
            "description": "Who runs the containers scan: `user` (default, the agent's user: "
            "docker through the docker group, its own podman) or `root` (a second agent "
            "instance, containers only: root's and every user's rootless podman; Linux only).",
        },
        "client": {
            "type": "boolean",
            "description": "A laptop or desktop: patch compliance in the weekly report, and its "
            "findings only in DefectDojo and the default views when KEV or P1 (default: true "
            "for kind macos).",
        },
        "govulncheck": {
            "type": "string",
            "pattern": "^/",
            "description": "Absolute path of govulncheck on the host: the agent checks which "
            "Go vulnerabilities its binaries, and those in its containers' images, can reach "
            "(docs/reachability.md). Off when unset.",
        },
        "crypto": {
            "type": "boolean",
            "description": "Collect host crypto facts for the post-quantum inventory: the "
            "sshd's key exchange, cipher and MAC settings and host keys, the SSH client's "
            "settings (ssh -G) and the certificates under cert_dirs, into the host project "
            "(#226). Servers and clients; off by default.",
        },
        "cert_dirs": {
            "type": "array",
            "items": {"type": "string", "pattern": "^/"},
            "description": "With crypto: directories (absolute) whose .pem/.crt/.cer "
            "certificates the agent's user reads; a file with a private key in it is skipped.",
        },
        "tls_ports": {
            "type": "array",
            "items": {"type": "integer", "minimum": 1, "maximum": 65535},
            "maxItems": 20,
            "description": "With crypto: TCP ports of TLS listeners on this host. The agent "
            "makes one handshake to 127.0.0.1 on each (openssl s_client, no data sent) to see "
            "whether a post-quantum hybrid group (X25519MLKEM768) is negotiated. Off when unset.",
        },
    }
    name = {"type": "object", "propertyNames": {"pattern": _NAME_RE.pattern}}
    sources = {
        "type": "array",
        "items": {"type": "string", "pattern": _ACCESS_SOURCE_RE.pattern},
        "description": "Tailnet policy sources: group:<name>, autogroup:member (or admin, owner, "
        "it-admin, network-admin) or a user login. No tags.",
    }
    access_global = {
        "admin": "Administer every service (the local admin accounts stay as break-glass).",
        "soc": "Read everything, every team.",
        "config-admin": "Edit the configuration on the start page.",
    }
    access: dict[str, Any] = {
        n: {
            "type": "object",
            "additionalProperties": False,
            "description": access_global[n],
            "properties": {"members": sources},
        }
        for n in ACCESS_GLOBAL
    }
    for t in teams:
        access.setdefault(
            t,
            {
                "type": "object",
                "additionalProperties": False,
                "description": f"Roles in team {t}.",
                "properties": {role: sources for role in ACCESS_TEAM_ROLES},
            },
        )
    strings = {"type": "array", "items": {"type": "string", "minLength": 1}}
    name_str = {"type": "string", "pattern": _NAME_RE.pattern}
    cpe_str = {"type": "string", "pattern": _CPE_PART_RE.pattern}
    return {
        "$schema": "http://json-schema.org/draft-07/schema#",
        "title": "vulnflow machines.toml",
        "description": "Your hosts, code, GitHub repositories and asset context. Generated by "
        "`vulnflow schema`; see machines.example.toml.",
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "groups": {
                **name,
                "description": "Shared settings plus the hosts in them. Never exposure or "
                "criticality: one group can run a public service and an internal admin page.",
                "additionalProperties": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        **machine,
                        "hosts": {"type": "array", "items": name_str},
                    },
                },
            },
            "hosts": {
                **name,
                "description": "Per-host settings and asset context of the host project.",
                "additionalProperties": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        **machine,
                        **context,
                        "group": _s("Join a group without being in its hosts list."),
                        "version": {"type": "string", "description": "Fixed DT project version."},
                        "images": {
                            "type": "object",
                            "description": "Asset context of the container projects on this "
                            'host, by image name, its last part, or a glob; `"*"` catches the '
                            "rest.",
                            "additionalProperties": context_entry,
                        },
                        "packages": {
                            "type": "object",
                            "description": "Asset context of packages in the host project (OS "
                            "packages, modules in its binaries), by name or glob; overrides the "
                            "host's context field by field when ranking their findings.",
                            "additionalProperties": context_entry,
                        },
                    },
                },
            },
            "code": {
                **name,
                "description": "Application code (with its installed dependencies) on a host.",
                "additionalProperties": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["host", "path"],
                    "properties": {
                        "host": {"type": "string"},
                        "path": {"type": "string", "description": "Absolute path on that host."},
                        "team": team,
                        "version": {"type": "string"},
                        **context,
                    },
                },
            },
            "github": {
                **name,
                "description": "GitHub repositories whose releases carry a CycloneDX SBOM.",
                "additionalProperties": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["repo"],
                    "properties": {
                        "repo": _s("owner/repo", pattern=_REPO_RE.pattern),
                        "asset": _s("Glob on the release assets (default *.cdx.json)."),
                        "team": team,
                        "verify": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["identity"],
                            "description": "Require a keyless cosign signature from this "
                            "workflow (docs/sboms.md).",
                            "properties": {
                                "identity": _s("The signing workflow's identity (a glob)."),
                                "issuer": _s(
                                    f"OIDC issuer (default {GITHUB_OIDC_ISSUER}).", pattern="^https://"
                                ),
                            },
                        },
                        **context,
                    },
                },
            },
            "projects": {
                "type": "object",
                "description": "Asset context for any other Dependency-Track project, by name "
                "(e.g. from CI).",
                "additionalProperties": context_entry,
            },
            "subscriptions": {
                "type": "object",
                "description": "Extra OpenCVE subscriptions per team.",
                "propertyNames": {"enum": teams},
                "additionalProperties": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "vendors": {"type": "array", "items": cpe_str},
                        "products": {
                            "type": "object",
                            "propertyNames": {"pattern": _CPE_PART_RE.pattern},
                            "additionalProperties": {
                                "type": "array",
                                "items": {"type": "string", "pattern": _CPE_PART_RE.pattern},
                            },
                        },
                    },
                },
            },
            "chat": {
                **name,
                "description": "Mattermost channels for noisy products (the Linux kernel, a "
                "chatty vendor). Alerts for them go there instead of the team's channel; "
                "`./vulnflow.sh chat-up` creates the channel and its webhook.",
                "propertyNames": {
                    "pattern": "^[a-z0-9][a-z0-9-]{0,62}$",
                    "not": {"enum": ["alerts", "soc"]},
                },
                "additionalProperties": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["match"],
                    "properties": {
                        "match": {
                            "type": "array",
                            "minItems": 1,
                            "items": {
                                "type": "string",
                                "pattern": "^[a-z0-9][a-z0-9._~+-]*(:[a-z0-9][a-z0-9._~+-]*)?$",
                            },
                            "description": 'NVD "vendor" (all its products) or "vendor:product".',
                        },
                        "min_tier": {
                            "type": "integer",
                            "enum": [1, 2, 3, 4],
                            "description": "Lowest tier posted (default: the team channel's, P2).",
                        },
                    },
                },
            },
            "news": {
                "type": "object",
                "description": "Per-team OSINT newsletter (`vulnflow newsletter`): feeds and "
                "where each team's newsletter goes.",
                "additionalProperties": False,
                "properties": {
                    "feeds": {
                        **name,
                        "description": "RSS, Atom or JSON Feed URLs, downloaded whole and "
                        "filtered locally (never searched per keyword).",
                        "additionalProperties": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["url"],
                            "properties": {
                                "url": _s("The feed URL (http or https).", pattern="^https?://"),
                                "kind": {
                                    "type": "string",
                                    "enum": list(NEWS_KINDS),
                                    "description": "advisory, cert, exploit (items count as a "
                                    "public exploit) or news.",
                                },
                                "teams": {
                                    "type": "array",
                                    "items": {"type": "string", "enum": teams},
                                    "description": "Send every item to these teams; empty: "
                                    "match each item against every team.",
                                },
                                "enabled": {"type": "boolean"},
                            },
                        },
                    },
                    "teams": {
                        "type": "object",
                        "propertyNames": {"enum": teams},
                        "additionalProperties": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {
                                "to": _s("E-mail address for this team's newsletter."),
                                "keywords": {
                                    "type": "array",
                                    "items": {"type": "string"},
                                    "description": "Extra words to match in feed items.",
                                },
                            },
                        },
                    },
                },
            },
            "triage": {
                **name,
                "description": "Reviewed decisions every dt2dojo round applies to matching open "
                "findings (`vulnflow triage-rules` shows what it would do).",
                "additionalProperties": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["vulnerabilities", "component", "reason", "review_by"],
                    "properties": {
                        "vulnerabilities": {
                            **strings,
                            "minItems": 1,
                            "description": "Vulnerability ids; a finding's DT aliases count too.",
                        },
                        "component": _s("Component name, case-insensitive."),
                        "reason": _s("Why; becomes the analysis comment."),
                        "review_by": {
                            "type": "string",
                            "format": "date",
                            "description": f"A TOML date, at most {TRIAGE_MAX_DAYS} days ahead: "
                            "then the rule stops and its findings show again.",
                        },
                        "state": {
                            "type": "string",
                            "enum": list(TRIAGE_STATES),
                            "description": "Default NOT_AFFECTED; EXPLOITABLE (an accepted risk) "
                            "needs response.",
                        },
                        "justification": {
                            "type": "string",
                            "enum": list(TRIAGE_JUSTIFICATIONS),
                            "description": "Only with state NOT_AFFECTED.",
                        },
                        "response": {
                            "type": "string",
                            "enum": list(TRIAGE_RESPONSES),
                            "description": "Only with state EXPLOITABLE, and required there.",
                        },
                        "versions": {**strings, "description": "Component versions."},
                        "projects": {**strings, "description": "fnmatch on the project name."},
                        "teams": {"type": "array", "items": {"type": "string", "enum": teams}},
                        "allow_kev": {
                            "type": "boolean",
                            "description": "Also KEV-listed vulnerabilities (skipped by default).",
                        },
                    },
                },
            },
            "access": {
                "type": "object",
                "description": "People's roles through tsidp (`vulnflow access-policy` prints the "
                "tailnet grants): a team's viewer/triager/admin, or admin/soc/config-admin members.",
                "additionalProperties": False,
                "properties": access,
            },
            "cpe_map": {
                "type": "object",
                "description": "Formula, cask or bundle id -> NVD vendor:product.",
                "additionalProperties": {"type": "string", "pattern": _CPE_PAIR_RE.pattern},
            },
        },
    }


def render(inv: Inventory) -> str:
    return json.dumps(machines_schema(inv), indent=2) + "\n"
