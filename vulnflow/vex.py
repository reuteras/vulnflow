"""Our triage decisions as CycloneDX VEX, and other people's VEX into ours (#212).

Export (`vulnflow vex export`): one CycloneDX 1.6 VEX document per Dependency-Track project
with every finding somebody decided on (suppressed ones included): state, justification,
response, and as `detail` the latest comment, which is where vulnflow and the people using
it keep the reason, who decided and the review date. Read with the glue's read-only key
(findings, then the analysis of each decided finding for its comments).

DT 5.2.2 has its own export (`GET /api/v1/vex/cyclonedx/project/{uuid}`, VIEW_VULNERABILITY
is enough), but its `detail` is the analysis' "details" field, not the comments, so the
reasons would be lost; and its import (`PUT`/`POST /api/v1/vex`, VULNERABILITY_ANALYSIS)
writes any state, `affected` included, over a person's analysis, with no ledger. Both were
read in the 5.2.2 tag (VexResource, CycloneDXExporter, ModelConverter, CycloneDXVexImporter).

Import (`vulnflow vex import FILE --project NAME[@VERSION]`): a VEX document somebody gave
us (a vendor's, govulncheck's `-format openvex`), CycloneDX VEX or OpenVEX, read from a
local file; nothing is fetched. Only `not_affected` (and CycloneDX `false_positive`)
statements are applied, through `triage.apply_ignores` with the maintenance key: the same
ledger as `ignore` (so `unignore` takes them back), the file and its author in the comment,
and findings somebody already triaged are left alone. A statement that a finding *is*
affected (or exploitable, fixed, under investigation) is never imported: it can only
reopen or override what we decided, and is reported instead.

A statement matches a finding when one of its ids (id/name and aliases) is the finding's
id or a DT alias of it, and its package URL is the finding component's (versions compared
when the statement has one; Go's `v`/`go` prefixes ignored, percent-encoding undone). A
CycloneDX statement about the document's own metadata component, or an OpenVEX product
that is not a package URL and has no subcomponents, is about the whole project: it matches
the vulnerability on any component of it.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from .clients import DependencyTrack, DTProject, project_label
from .config import Inventory
from .duplicates import vulnerability_ids
from .patches import purl_base
from .prune import _reason as latest_comment
from .triage import UNSET, IgnoreItem, apply_ignores, current_analysis

SPEC_VERSION = "1.6"
VEX_MAX_BYTES = 50 * 1024 * 1024
# DT analysis -> CycloneDX 1.6 (vulnerability.analysis); the justification and response
# names are the same, lower-cased
CDX_STATES = {
    "NOT_AFFECTED": "not_affected",
    "FALSE_POSITIVE": "false_positive",
    "EXPLOITABLE": "exploitable",
    "IN_TRIAGE": "in_triage",
    "RESOLVED": "resolved",
}
DT_JUSTIFICATIONS = (
    "CODE_NOT_PRESENT",
    "CODE_NOT_REACHABLE",
    "REQUIRES_CONFIGURATION",
    "REQUIRES_DEPENDENCY",
    "REQUIRES_ENVIRONMENT",
    "PROTECTED_BY_COMPILER",
    "PROTECTED_AT_RUNTIME",
    "PROTECTED_AT_PERIMETER",
    "PROTECTED_BY_MITIGATING_CONTROL",
)
# OpenVEX v0.2.0 justifications -> the nearest DT one
OPENVEX_JUSTIFICATIONS = {
    "component_not_present": "CODE_NOT_PRESENT",
    "vulnerable_code_not_present": "CODE_NOT_PRESENT",
    "vulnerable_code_not_in_execute_path": "CODE_NOT_REACHABLE",
    "vulnerable_code_cannot_be_controlled_by_adversary": "PROTECTED_BY_MITIGATING_CONTROL",
    "inline_mitigations_already_exist": "PROTECTED_BY_MITIGATING_CONTROL",
}
IMPORTED = {"not_affected": "NOT_AFFECTED", "false_positive": "FALSE_POSITIVE"}
WHOLE_PROJECT = ""  # a statement's purl that matches every component


class VexError(ValueError):
    pass


# ---- export ----------------------------------------------------------------------------


def _bom_ref(component: dict[str, Any]) -> str:
    return f"dt:{component.get('uuid')}"


def export_project(dt: DependencyTrack, p: DTProject, timestamp: str) -> dict[str, Any]:
    """The project's decided findings as a CycloneDX VEX document. `timestamp` (ISO 8601,
    UTC) also seeds the serial number, so the same input gives the same document."""
    components: dict[str, dict[str, Any]] = {}
    vulns: list[dict[str, Any]] = []
    for f in dt.findings(p.uuid, suppressed=True):
        c, v = f.get("component") or {}, f.get("vulnerability") or {}
        if str((f.get("analysis") or {}).get("state") or "") in UNSET:
            continue
        a = current_analysis(dt.http, p.uuid, str(c.get("uuid")), str(v.get("uuid")))
        state = CDX_STATES.get(str(a.get("analysisState") or ""))
        if state is None:
            continue
        analysis: dict[str, Any] = {"state": state}
        just = str(a.get("analysisJustification") or "")
        if just in DT_JUSTIFICATIONS:
            analysis["justification"] = just.lower()
        resp = str(a.get("analysisResponse") or "")
        if resp not in UNSET:
            analysis["response"] = [resp.lower()]
        detail = latest_comment(a)
        if detail:
            analysis["detail"] = detail
        ref = _bom_ref(c)
        comp = {"type": "library", "bom-ref": ref, "name": str(c.get("name") or "")}
        comp |= {"version": str(c["version"])} if c.get("version") else {}
        comp |= {"purl": str(c["purl"])} if c.get("purl") else {}
        components[ref] = comp
        entry: dict[str, Any] = {"id": str(v.get("vulnId") or "")}
        if v.get("source"):
            entry["source"] = {"name": str(v["source"])}
        entry |= {"analysis": analysis, "affects": [{"ref": ref}]}
        vulns.append(entry)
    serial = uuid.uuid5(uuid.NAMESPACE_URL, f"vulnflow:vex:{p.uuid}:{timestamp}")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {"components": [{"type": "application", "name": "vulnflow"}]},
            "component": {
                "type": "application",
                "bom-ref": "project",
                "name": p.name,
                **({"version": p.version} if p.version else {}),
            },
        },
        "components": sorted(components.values(), key=lambda x: (x["name"], x.get("version", ""))),
        "vulnerabilities": sorted(vulns, key=lambda x: (x["id"], x["affects"][0]["ref"])),
    }


def export_file_name(p: DTProject) -> str:
    safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in project_label(p.name, p.version))
    return f"{safe}.vex.cdx.json"


# ---- import ----------------------------------------------------------------------------


@dataclass
class Statement:
    ids: set[str]  # the vulnerability's id/name and aliases
    purls: list[str]  # the package URLs it is about; [WHOLE_PROJECT] for the project
    status: str  # not_affected, affected, false_positive, ...
    justification: str = ""  # DT's name, "" if none
    detail: str = ""


@dataclass
class VexDoc:
    kind: str  # "CycloneDX" or "OpenVEX"
    author: str
    timestamp: str
    statements: list[Statement] = field(default_factory=list)


def _vuln_id(s: str) -> str:
    """OpenVEX ids may be URLs (https://pkg.go.dev/vuln/GO-2021-0113): keep the last part."""
    return s.rstrip("/").rsplit("/", 1)[-1] if "://" in s else s


def _cyclonedx(doc: dict[str, Any]) -> VexDoc:
    meta = doc.get("metadata") or {}
    project_ref = str((meta.get("component") or {}).get("bom-ref") or "")
    purls: dict[str, str] = {}

    def walk(comps: list[Any]) -> None:
        for c in comps or []:
            if isinstance(c, dict):
                if c.get("bom-ref"):
                    purls[str(c["bom-ref"])] = str(c.get("purl") or "")
                walk(c.get("components") or [])

    walk(doc.get("components") or [])
    authors = meta.get("authors") or []
    author = ", ".join(str(a.get("name")) for a in authors if isinstance(a, dict) and a.get("name"))
    out = VexDoc("CycloneDX", author, str(meta.get("timestamp") or ""))
    for v in doc.get("vulnerabilities") or []:
        a = v.get("analysis") or {}
        ids = {str(v.get("id") or "")} | {
            str(r.get("id")) for r in v.get("references") or [] if isinstance(r, dict) and r.get("id")
        }
        targets = []
        for af in v.get("affects") or []:
            ref = str((af or {}).get("ref") or "")
            if ref and ref == project_ref:
                targets.append(WHOLE_PROJECT)
            elif purls.get(ref):
                targets.append(purls[ref])
        just = str(a.get("justification") or "").upper()
        out.statements.append(
            Statement(
                ids=ids - {""},
                purls=targets,
                status=str(a.get("state") or ""),
                justification=just if just in DT_JUSTIFICATIONS else "",
                detail=str(a.get("detail") or ""),
            )
        )
    return out


def _openvex(doc: dict[str, Any]) -> VexDoc:
    out = VexDoc("OpenVEX", str(doc.get("author") or ""), str(doc.get("timestamp") or ""))
    for st in doc.get("statements") or []:
        v = st.get("vulnerability") or {}
        ids = {_vuln_id(str(v.get(k) or "")) for k in ("name", "@id")} | {
            str(x) for x in v.get("aliases") or []
        }
        targets: list[str] = []
        for prod in st.get("products") or []:
            subs = [
                str(s.get("@id") or "") for s in prod.get("subcomponents") or [] if isinstance(s, dict)
            ]
            pid = str(prod.get("@id") or "")
            if subs:
                targets += [s for s in subs if s.startswith("pkg:")]
            elif pid.startswith("pkg:"):
                targets.append(pid)
            else:
                targets.append(WHOLE_PROJECT)
        out.statements.append(
            Statement(
                ids=ids - {""},
                purls=targets,
                status=str(st.get("status") or ""),
                justification=OPENVEX_JUSTIFICATIONS.get(str(st.get("justification") or ""), ""),
                detail=str(st.get("impact_statement") or st.get("status_notes") or ""),
            )
        )
    return out


def parse(raw: bytes) -> VexDoc:
    if len(raw) > VEX_MAX_BYTES:
        raise VexError(f"larger than {VEX_MAX_BYTES} bytes")
    try:
        doc = json.loads(raw)
    except ValueError as e:
        raise VexError(f"not JSON: {e}") from e
    if not isinstance(doc, dict):
        raise VexError("not a VEX document")
    if doc.get("bomFormat") == "CycloneDX":
        return _cyclonedx(doc)
    if "openvex" in str(doc.get("@context") or ""):
        return _openvex(doc)
    raise VexError("neither CycloneDX (bomFormat) nor OpenVEX (@context)")


def _purl_key(purl: str) -> tuple[str, str]:
    """(base, version) for comparing package URLs from different tools: percent-encoding
    undone (govulncheck writes golang.org%2Fx%2Ftext), Go's v/go version prefixes dropped."""
    p = unquote(purl.split("#", 1)[0].split("?", 1)[0])
    base = purl_base(p)
    at = p.rfind("@")
    version = p[at + 1 :] if at > p.rfind("/") else ""
    if base.startswith("pkg:golang/"):
        for prefix in ("go", "v"):
            if version.startswith(prefix):
                version = version[len(prefix) :]
    return base, version


def _matches(statement_purl: str, component_purl: str) -> bool:
    if statement_purl == WHOLE_PROJECT:
        return True
    if not component_purl:
        return False
    sb, sv = _purl_key(statement_purl)
    cb, cv = _purl_key(component_purl)
    return sb == cb and (not sv or sv == cv)


@dataclass
class ImportReport:
    written: list[str] = field(default_factory=list)
    already: int = 0
    kept: int = 0  # somebody already triaged them
    refused: list[str] = field(default_factory=list)  # statements we never import
    unmatched: int = 0  # importable statements that match no open finding
    errors: list[str] = field(default_factory=list)


def import_vex(
    dt: DependencyTrack,
    team: str,
    p: DTProject,
    vex: VexDoc,
    source: str,
    *,
    apply: bool = False,
    ledger: Path | None = None,
    today: date | None = None,
) -> ImportReport:
    """Apply the document's not_affected/false_positive statements to the project's open
    findings. `source` names the file in the comment."""
    rep = ImportReport()
    today = today or date.today()
    findings = dt.findings(p.uuid)
    groups: dict[tuple[str, str], list[IgnoreItem]] = {}
    seen: set[tuple[str, str]] = set()
    who = f"{vex.kind} VEX {source}" + (f" by {vex.author}" if vex.author else "")
    who += f" ({vex.timestamp[:10]})" if vex.timestamp else ""
    for st in vex.statements:
        state = IMPORTED.get(st.status)
        name = sorted(st.ids)[0] if st.ids else "?"
        if state is None:
            rep.refused.append(f"{name}: {st.status or 'no status'} (only not_affected is imported)")
            continue
        hit = False
        for f in findings:
            c, v = f.get("component") or {}, f.get("vulnerability") or {}
            if not (vulnerability_ids(v) & st.ids):
                continue
            if not any(_matches(x, str(c.get("purl") or "")) for x in st.purls):
                continue
            hit = True
            key = (str(c.get("uuid")), str(v.get("uuid")))
            if key in seen:
                continue
            seen.add(key)
            why = f": {' '.join(st.detail.split())[:200]}" if st.detail.strip() else ""
            item = IgnoreItem(
                team=team,
                project=p.name,
                project_uuid=p.uuid,
                component=str(c.get("name") or ""),
                version=str(c.get("version") or ""),
                component_uuid=key[0],
                vuln_id=str(v.get("vulnId") or ""),
                vuln_uuid=key[1],
                comment=f"{who}: {st.status}{why}; imported via vulnflow; reviewed {today}",
                project_version=p.version,
            )
            just = st.justification if state == "NOT_AFFECTED" else ""
            groups.setdefault((state, just), []).append(item)
        if not hit:
            rep.unmatched += 1
    for (state, just), items in sorted(groups.items()):
        what = state + (f" ({just})" if just else "")

        def line(it: IgnoreItem, what: str = what) -> str:
            return f"{it.label}: {it.component} {it.vuln_id} <- {what}"

        if not apply:
            rep.written += sorted(line(it) for it in items)
            continue
        written, skipped, kept, errors = apply_ignores(
            dt.http, items, state, just or None, ledger=ledger
        )
        rep.written += sorted(line(it) for it in written)
        rep.already += len(skipped)
        rep.kept += len(kept)
        rep.errors += errors
    return rep


def find_projects(
    inv: Inventory, dt: DependencyTrack, spec: str, team: str = ""
) -> list[tuple[str, DTProject]]:
    """(team, project) for NAME or NAME@VERSION (the version is what follows the last @ that
    comes after the name's first character), active projects only, each project once."""
    name, _, version = spec.rpartition("@") if "@" in spec[1:] else (spec, "", "")
    out: list[tuple[str, DTProject]] = []
    seen: set[str] = set()
    for key, t in sorted(inv.teams.items()):
        if team and key != team:
            continue
        for p in dt.projects_by_tag(t.dtrack_tag):
            if (
                p.active
                and p.uuid not in seen
                and (not spec or (p.name == name and version in ("", p.version)))
            ):
                seen.add(p.uuid)
                out.append((key, p))
    return out
