"""Batch jobs: inventory sync and Dependency-Track -> DefectDojo transfer."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .clients import DefectDojo, DependencyTrack, DTProject, OpenCVE
from .config import Inventory, Machines, Team
from .dojo_tiers import apply_tiers
from .ranking import Ranker

log = logging.getLogger(__name__)

# DT project tags copied to DefectDojo (the agent sets them; team-* is there already)
# carried to DefectDojo: where it runs, what it is, and its asset context (context.py)
DOJO_TAG_PREFIXES = ("host-", "kind-", "group-", "exposure-", "input-", "crit-", "flag-")


@dataclass
class Report:
    done: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def print(self) -> None:
        for line in self.done:
            print(f"  ok    {line}")
        for line in self.warnings:
            print(f"  WARN  {line}")
        for line in self.errors:
            print(f"  ERROR {line}")


def sync_inventory(
    inv: Inventory,
    *,
    opencve: OpenCVE | None,
    dtrack: DependencyTrack | None,
    dojo: DefectDojo | None,
    create_projects: bool = False,
    dry_run: bool = False,
) -> Report:
    rep = Report()
    for team in inv.teams.values():
        n_products = sum(len(v) for v in team.products.values())
        # ---- OpenCVE: per-team project subscriptions
        if opencve:
            try:
                if not opencve.project_exists(team.opencve_project):
                    if create_projects and not dry_run:
                        opencve.create_project(team.opencve_project, team.display_name)
                        rep.done.append(f"OpenCVE: created project '{team.opencve_project}'")
                    else:
                        rep.warnings.append(
                            f"OpenCVE: project '{team.opencve_project}' missing - create it in "
                            f"the UI (or rerun with --create-projects)"
                        )
                        continue
                if dry_run:
                    rep.done.append(
                        f"[dry-run] OpenCVE '{team.opencve_project}': would set "
                        f"{len(team.vendors)} vendors, {n_products} products"
                    )
                else:
                    opencve.put_subscriptions(team.opencve_project, team.vendors, team.products)
                    rep.done.append(
                        f"OpenCVE '{team.opencve_project}': "
                        f"{len(team.vendors)} vendors, {n_products} products"
                    )
            except Exception as e:
                rep.errors.append(f"OpenCVE '{team.opencve_project}': {e}")
        # ---- DefectDojo: one product type per team
        if dojo:
            try:
                if dry_run:
                    rep.done.append(
                        f"[dry-run] DefectDojo: would ensure product type "
                        f"'{team.defectdojo_product_type}'"
                    )
                else:
                    pt = dojo.ensure_product_type(team.defectdojo_product_type, team.display_name)
                    rep.done.append(
                        f"DefectDojo product type '{team.defectdojo_product_type}' (id {pt})"
                    )
            except Exception as e:
                rep.errors.append(f"DefectDojo '{team.defectdojo_product_type}': {e}")
        # ---- Dependency-Track: report coverage per team tag
        if dtrack:
            try:
                projs = dtrack.projects_by_tag(team.dtrack_tag)
                if projs:
                    rep.done.append(f"Dependency-Track tag '{team.dtrack_tag}': {len(projs)} project(s)")
                else:
                    rep.warnings.append(
                        f"Dependency-Track: no projects tagged '{team.dtrack_tag}' yet - upload an SBOM"
                    )
            except Exception as e:
                rep.errors.append(f"Dependency-Track tag '{team.dtrack_tag}': {e}")
    return rep


def reimport_project(
    dojo: DefectDojo, team: Team, p: DTProject, fpf: bytes, engagement: str
) -> dict[str, Any]:
    """One DT project's FPF into its DefectDojo product/test (one test per version). The
    project's host-/kind-/group- tags go on the test and its findings, so DefectDojo can
    filter by host or kind (a product such as container:nginx spans hosts)."""
    extra = sorted(t for t in p.tags if t.startswith(DOJO_TAG_PREFIXES))
    return dojo.reimport(
        scan_type=DefectDojo.FPF_SCAN_TYPE,
        report=fpf,
        filename=f"{p.name}-{p.version or 'na'}.fpf.json",
        product_name=p.name,
        product_type=team.defectdojo_product_type,
        engagement=engagement,
        tags=[team.dtrack_tag, "source-dtrack", *extra],
        test_title=f"Dependency-Track {p.version}".strip(),
        version=p.version,
        apply_tags_to_findings=True,
    )


def close_leftovers(
    dtrack: DependencyTrack, dojo: DefectDojo, team: Team, p: DTProject, engagement: str, *, apply: bool
) -> int:
    """Active DefectDojo findings of a retired (inactive) DT project, closed. `prune` closes
    them when it deactivates a project, but a project deactivated another way (by hand in
    DT's UI, or by an older vulnflow) kept them open for good, since rounds skip inactive
    projects (seen live 2026-11-27: 149 findings of a container retired on 2026-11-24).
    One query per inactive project; the close is the same empty re-import `prune` does.
    Returns how many findings were (or, without `apply`, would be) closed."""
    title = f"Dependency-Track {p.version}".strip()
    stale = sum(
        n
        for test_id, n in dojo.active_findings_by_test(p.name).items()
        if dojo.test_title(test_id) == title
    )
    if stale and apply:
        from .prune import _Proj, close_in_dojo

        close_in_dojo(dtrack, dojo, _Proj(team, p), engagement)
    return stale


def refresh_metrics(inv: Inventory, dt: DependencyTrack) -> tuple[int, list[str]]:
    """Recalculate the metrics of the teams' active projects, then the portfolio totals
    (DT's dashboard numbers), so analyses written this round show today instead of at
    DT's next daily recalculation. Returns (projects refreshed, errors)."""
    done, errors, seen = 0, [], set()
    for team in inv.teams.values():
        try:
            projects = [p for p in dt.projects_by_tag(team.dtrack_tag) if p.active]
        except Exception as e:
            errors.append(f"list DT projects for '{team.dtrack_tag}': {e}")
            continue
        for p in projects:
            if p.uuid in seen:
                continue
            seen.add(p.uuid)
            try:
                dt.refresh_project_metrics(p.uuid)
                done += 1
            except Exception as e:
                errors.append(f"{p.name}@{p.version}: {e}")
    try:
        dt.refresh_portfolio_metrics()
    except Exception as e:
        errors.append(f"portfolio: {e}")
    return done, errors


def dt_to_dojo(
    inv: Inventory,
    dtrack: DependencyTrack,
    dojo: DefectDojo,
    *,
    engagement: str = "Dependency-Track",
    dry_run: bool = False,
    maintenance: DependencyTrack | None = None,
    machines: Machines | None = None,
    ranker: Ranker | None = None,
    data_dir: Path | None = None,
    go_reach: bool = False,
    debian_accept: bool = False,
    tracker: Any = None,
) -> Report:
    """Copy findings per DT project into DefectDojo, routed to the owning team's product type.

    Re-import with close_old_findings means a component fixed in DT gets its finding
    closed in DefectDojo on the next run; triage notes/status live in DefectDojo.
    With a `maintenance` client (DT_MAINTENANCE_API_KEY) each round starts with `prune`:
    decisions carried to new versions, stale versions deactivated and closed in DefectDojo,
    then the Debian tracker's verdicts on new package versions (`debauto.auto_triage`, with
    `data_dir`; with `debian_accept` also what Debian calls minor) and the fixes Homebrew
    backported (`brewfix.backports`), with `go_reach`
    the Go findings govulncheck says aren't reachable (`goreach.reach`), then machines.toml's
    [triage.*] rules (`apply_rules`, ledger in `data_dir`), then the decisions queued on
    the start page (`triagequeue.apply_requests`, `data_dir`/triage-requests.jsonl), then
    `suppress_duplicates`: one finding per alias group stays open, decisions are copied to
    aliases (record in `data_dir`/duplicates.json). When any of these wrote something, DT's
    metrics are recalculated (`refresh_metrics`), or its dashboard lags until the next day.
    """
    rep = Report()
    if maintenance is not None:
        from .machines import agent_project
        from .prune import prune

        # the projects whose SBOM properties are evidence, not an uploader's claim (#255
        # review: go-reach, brew-backports and prune's _retire_claims)
        trusted = agent_project(machines)
        pr = prune(inv, maintenance, dojo, apply=not dry_run, engagement=engagement, trusted=trusted)
        tag = "[dry-run] " if dry_run else ""
        rep.done += [f"{tag}prune: carried {line}" for line in pr.carried]
        rep.done += [f"{tag}prune: deactivated {line}" for line in pr.deactivated]
        rep.done += [f"{tag}prune: reactivated {line}" for line in pr.reactivated]
        rep.done += [f"{tag}prune: review date passed, shown again: {line}" for line in pr.reopened]
        rep.done += [
            f"{tag}prune: SBOM-property decision reopened: {line}" for line in pr.claims_reopened
        ]
        rep.errors += [f"prune: {e}" for e in pr.errors]
        # Debian tracker verdicts on new package versions (#182), before the rules
        from .debauto import ACCEPT_ENV, auto_triage, minor_policy
        from .debian import DebianTracker

        policy = None
        if debian_accept and ranker is not None:
            policy = minor_policy(inv, ranker.kev, ranker.vectors, ranker.machines)
            if policy is None:
                rep.errors.append(f"debian: no KEV catalog, nothing accepted for {ACCEPT_ENV}")
        deb_writes: list[str] = []
        if data_dir is not None:
            da = auto_triage(
                inv,
                maintenance,
                tracker if tracker is not None else DebianTracker(data_dir),
                apply=not dry_run,
                ledger=data_dir / "ignored.jsonl",
                policy=policy,
            )
            deb_writes = da.written
            rep.done += [f"{tag}debian: {line}" for line in da.written]
            rep.errors += [f"debian: {e}" for e in da.errors]
        # findings Homebrew patched (#190): the agent's vulnflow:homebrew:resolves
        from .brewfix import backports

        bf = backports(
            inv,
            maintenance,
            apply=not dry_run,
            ledger=data_dir / "ignored.jsonl" if data_dir is not None else None,
            trusted=trusted,
        )
        deb_writes = [*deb_writes, *bf.written]
        rep.done += [f"{tag}homebrew: {line}" for line in bf.written]
        rep.errors += [f"homebrew: {e}" for e in bf.errors]
        if bf.gone:
            rep.done.append(
                f"homebrew: {bf.gone} component(s) uploaded again during the round, next round"
            )
        if go_reach:  # Go findings the binary can't reach (#211): the agent's govulncheck
            from .goreach import reach

            gr = reach(
                inv,
                maintenance,
                apply=not dry_run,
                ledger=data_dir / "ignored.jsonl" if data_dir is not None else None,
                trusted=trusted,
            )
            deb_writes = [*deb_writes, *gr.written, *gr.reopened]
            rep.done += [f"{tag}go-reach: {line}" for line in [*gr.written, *gr.reopened]]
            rep.errors += [f"go-reach: {e}" for e in gr.errors]
            if gr.gone:
                rep.done.append(
                    f"go-reach: {gr.gone} component(s) uploaded again during the round, next round"
                )
        rule_writes: list[str] = []
        if machines is not None and machines.triage_rules:
            from .rules import apply_rules

            ledger = data_dir / "ignored.jsonl" if data_dir is not None else None
            rr = apply_rules(
                inv,
                maintenance,
                machines.triage_rules,
                apply=not dry_run,
                ledger=ledger,
                kev=ranker.kev if ranker is not None else (),
            )
            rep.done += [f"{tag}triage rule: {line}" for line in rr.written]
            rule_writes = rr.written
            rep.done += [f"triage rule past its review date, not applied: {r}" for r in rr.expired]
            rep.errors += [f"triage rules: {e}" for e in rr.errors]
        # decisions people queued on the start page's triage view (#198)
        queue_writes: list[str] = []
        if data_dir is not None:
            from .triagequeue import QUEUE_FILE, apply_requests

            qr = apply_requests(
                inv,
                maintenance,
                data_dir / QUEUE_FILE,
                apply=not dry_run,
                ledger=data_dir / "ignored.jsonl",
            )
            queue_writes = [line for line in qr.written if not line.startswith("would ")]
            rep.done += [f"{tag}start page triage: {line}" for line in qr.written]
            rep.done += [
                f"start page triage, {k}: {line}" for k in ("already", "kept") for line in getattr(qr, k)
            ]
            rep.warnings += [f"start page triage refused: {line}" for line in qr.refused]
            rep.warnings += [f"start page triage expired: {line}" for line in qr.expired]
            rep.errors += [f"start page triage: {e}" for e in qr.errors]
        from .duplicates import suppress_duplicates

        record = data_dir / "duplicates.json" if data_dir is not None else None
        dup = suppress_duplicates(inv, maintenance, apply=not dry_run, record_path=record)
        rep.done += [f"{tag}duplicates: suppressed {line}" for line in dup.suppressed]
        rep.done += [f"{tag}duplicates: kept open again {line}" for line in dup.restored]
        rep.done += [f"{tag}duplicates: decision copied to alias {line}" for line in dup.copied]
        if dup.left_alone:
            rep.done.append(f"duplicates: {len(dup.left_alone)} triaged group(s) left alone")
        rep.errors += [f"duplicates: {e}" for e in dup.errors]
        analyses_changed = [
            *pr.carried,
            *pr.reopened,
            *pr.claims_reopened,
            *pr.deactivated,
            *pr.reactivated,
            *deb_writes,
            *rule_writes,
            *queue_writes,
            *dup.suppressed,
            *dup.restored,
            *dup.copied,
        ]
        if analyses_changed and not dry_run:
            n, errors = refresh_metrics(inv, maintenance)
            rep.done.append(f"metrics: recalculated for {n} project(s) and the portfolio")
            rep.errors += [f"metrics: {e}" for e in errors]
        if machines is not None:
            from .context import apply_context

            cx = apply_context(inv, machines, maintenance, apply=not dry_run)
            rep.done += [f"{tag}context: {line}" for line in cx.changed]
            rep.errors += [f"context: {e}" for e in cx.errors]
    inactive = 0
    from .compliance import client_projects
    from .holdback import FILE as HELD_FILE
    from .holdback import HoldBack, counts, summary
    from .holdback import write as write_held
    from .machines import agent_project

    # findings that can't affect us stay out of DefectDojo (#225); KEV always goes on
    hb = (
        HoldBack(
            ranker,
            tracker=tracker,
            clients=client_projects(machines),
            dt=dtrack,
            trusted=agent_project(machines),  # slimming data only from agents' own projects
        )
        if ranker is not None
        else None
    )
    failed: set[str] = set()  # projects whose held-back entries are kept from the last round
    for team in inv.teams.values():
        try:
            projects = dtrack.projects_by_tag(team.dtrack_tag)
        except Exception as e:
            failed.add(f"team:{team.key}")
            rep.errors.append(f"list DT projects for '{team.dtrack_tag}': {e}")
            continue
        for p in projects:
            label = f"{p.name}@{p.version or '-'} -> {team.defectdojo_product_type}"
            if not p.active:  # retired by prune (or by hand); its findings are closed
                inactive += 1
                try:
                    stale = close_leftovers(dtrack, dojo, team, p, engagement, apply=not dry_run)
                    if stale:
                        what = "would close" if dry_run else "closed"
                        rep.done.append(
                            f"{label}: retired, {what} {stale} finding(s) left open in DefectDojo"
                        )
                except Exception as e:
                    rep.errors.append(f"{label}: closing findings of the retired project: {e}")
                continue
            if dry_run:
                rep.done.append(f"[dry-run] {label}")
                continue
            try:
                fpf = dtrack.export_fpf(p.uuid)
                left_out = ""
                ranked_for = team.key
                held: dict[str, str] = {}
                if hb is not None:
                    # every finding ranked here once, held back or not (finding-watch's record)
                    fpf, held = hb.split(fpf, p, team.key)
                    ranked_for = ""
                    if held:
                        left_out = ", " + summary(counts(held.values()))
                res = reimport_project(dojo, team, p, fpf, engagement)
                stats = res.get("statistics", {}).get("after", {}).get("total", {})
                tiers = ""
                test_id = res.get("test_id") or res.get("test")
                if ranker is not None and test_id:
                    try:
                        updated, ranked = apply_tiers(
                            dojo, int(test_id), p, fpf, ranker, ranked_for, held
                        )
                        tiers = f", tiers: {updated} of {ranked} updated" if updated else ""
                    except Exception as e:  # the import itself worked
                        rep.errors.append(f"{label}: tiers in DefectDojo: {e}")
                active = stats.get("active", "?")
                rep.done.append(f"{label} (active findings: {active}{tiers}{left_out})")
            except Exception as e:
                failed.add(p.uuid)
                rep.errors.append(f"{label}: {e}")
    if inactive:
        rep.done.append(f"{inactive} inactive project(s) skipped (retired versions)")
    if hb is not None:
        rep.errors += [f"hold-back: {e}" for e in hb.errors]
        if data_dir is not None and not dry_run:
            try:
                write_held(data_dir / HELD_FILE, hb.held, failed, images=hb.images)
            except OSError as e:
                rep.errors.append(f"hold-back: {HELD_FILE}: {e}")
    return rep
