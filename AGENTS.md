# AGENTS.md

Guidance for AI coding agents working in this repository. Human-facing docs are in
[README.md](README.md) and [docs/](docs/).

## Project shape

- `vulnflow/` is the glue (Python ≥ 3.11, no runtime dependencies today; see "Versions and
  dependencies"): CLI in `__main__.py`, API clients in
  `clients.py`, first-run automation in `bootstrap.py`, webhook receiver in `receiver.py`.
- `vulnflow.sh` orchestrates the three upstream stacks with each project's *own* install method
  (OpenCVE `install.sh`, DefectDojo's compose file, Dependency-Track's quickstart compose)
  plus small overlays in `stacks/` and `deploy/`. Don't merge them into one compose file.
- Own machines **push**: `scripts/vulnflow-agent.py` runs on each server/laptop from a timer
  (`deploy/agent/`) and uploads to Dependency-Track over the tailnet; nothing connects to the
  machines. It is one file, standard library only, and must keep running on macOS's
  Python 3.9 (no `match`, no runtime `X | Y`; annotations are fine with `from __future__
  import annotations`). CI runs it on 3.9 (`agent-py39` in `tests.yml`). Its
  `CONFIG_FORMAT` must match `AGENT_CONFIG_FORMAT` in `vulnflow/machines.py`, which renders
  the per-host config (`vulnflow agent-bundle`). It runs as the user who installed it
  (`deploy/agent/install-linux.sh` writes `User=`); only `config-root.json` (`containers_as =
  "root"`, containers scan only) runs as root, in `vulnflow-agent-root.service`, and then
  only with tools from `ROOT_PATH` that root owns all the way up. Keep that split: don't add
  scans to the root instance. Each host has its own DT team
  `agent-<host>` with only `BOM_UPLOAD` + `PROJECT_CREATION_UPLOAD`, and DT's portfolio access
  control (`dt-acl`, `machines.acl_wanted`) limits it to its own projects. Mapping needs the
  admin login on the host: never give a container's key `ACCESS_MANAGEMENT*` (it can mint
  keys for any team). A container project's version is `<tag>+<host>` (the agent's
  `project_version`), so the same image on two hosts is two projects and `acl_wanted` maps
  a host only to its own; a version without `+` is a legacy shared project (old agents).
- TUI: `vulnflow tui` (`vulnflow/tui.py`, stdlib `curses`); its screen logic takes any object
  with curses' window methods so tests drive it with a fake. Marking goes through
  `triage.apply_ignores` like `ignore`; keep the two writing the same analysis and ledger.
- Email reports: `vulnflow report daily|weekly` (`vulnflow/report.py`) builds the digest;
  `./vulnflow.sh report` mails it with the host's `sendmail` (no SMTP code or credentials in
  vulnflow) and `./vulnflow.sh schedule` installs the systemd units in `deploy/timers/`.
- Noisy-product chat channels: `[chat.<name>]` in `machines.toml` (`config.ChatChannel`,
  routing in `receiver.route_channels`). Matching alerts leave the team channel for
  `VULNFLOW_CHAT_WEBHOOK_<NAME>` (written by `mm-bootstrap`); the SOC channel is unaffected.
  A channel is shared by all teams: each CVE change is posted once (`receiver.ChannelSeen`,
  24 h, `data/alerts.channels-seen.json`) naming every team whose subscriptions cover it,
  although OpenCVE sends one webhook per team project. The match is on the change's
  `cve.subscriptions.raw` (`vendor` / `vendor$PRODUCT$product`: the project's subscriptions
  in the CVE's vendors, v3.1.0 `BaseNotifier.prepare_payload`), so a team subscribed to a
  whole vendor never matches `vendor:product`; `config.chat_channel_warnings` says so.
  `finding-watch` (`vulnflow/findwatch.py`) routes Dependency-Track findings to the same
  channels by the component's CPE (`ChatChannel.matches`), one line per vulnerability across
  hosts; the team and `[chat.*]` channels share one record in `data/findings-notified.json`.
  It holds back NVD "every version" matches (`disputed.any_version_reason`, offline
  `NvdFeeds`: cached indexes only, never a feed download in a round).
- KEV channels: `kev-watch` (`vulnflow/kevwatch.py`, every `dt2dojo` round) posts new KEV
  entries to the team and SOC channels once per CVE, and to a channel per catalog
  (`CATALOG_CHANNELS`: `VULNFLOW_KEV_WEBHOOK_CISA` / `_VULNCHECK`, created by `mm-bootstrap`)
  with a record per catalog in `kev-seen.json` (`channels`). Entries come from
  `KevCache.by_source()`, each as its catalog lists it. A first run (of the watch, a new
  source or a new channel) only records, so nothing floods the chat.
  KEV is always matched on a finding's id **and its aliases** (`intel.kev_id` /
  `intel.vuln_ids`, DEBIAN-CVE-* counts as its CVE): DT files findings under GO-, GHSA-,
  PYSEC- or DEBIAN- ids while the catalogs list CVEs. Never test `vulnId in kev` alone.
- Triage from a phone (#198): the start page's `/triage` (`webapp/vulnflow_web/triage_view.py`)
  lists findings with the read-only `DT_WEB_API_KEY` (rows from `vulnflow/findrows.py`,
  shared with the TUI so the web image needs no curses) and queues decisions in
  `data/triage-requests.jsonl` (`vulnflow/triagequeue.py`, host file bind-mounted into
  `web` and `dt2dojo`, created group-writable by `glue_compose`). Every `dt2dojo` round
  after the triage rules re-checks each request (roles from the recorded `groups`, the
  finding still open in that team) and writes it with the maintenance key through
  `triage.apply_ignores`. Keep it that way: `web` never gets a key that writes.
- Tab completion: `./vulnflow.sh completion` (`vulnflow/completion.py`) generates a bash/zsh
  script from `vulnflow.sh`'s top-level `case` block and `build_parser()`. A new
  `vulnflow.sh` command with fixed arguments needs an entry in `SCRIPT_ARGS`; the Python
  CLI needs nothing. Checked by tests in a real bash and by hand in zsh.
  `./vulnflow.sh cli ARGS` runs the Python CLI on the host the way the script's own
  `vulnflow` function does (`.env`, `VULNFLOW_CHAT_HOOK_BASE`).
- Newsletters: `vulnflow newsletter weekly|daily|alert <id>` (`vulnflow/news.py`): feeds from
  `[news.*]` in `machines.toml`, matched per team. Feeds are always downloaded whole and
  filtered locally; never add a request that carries a team's keywords, products or CVEs
  (it would show their stack). Feed XML goes through `xml.etree` (expat's limits); keep it
  without generated summaries.
- Device list (`vulnflow/devices.py`, `device-sboms`, every `dt2dojo` round): network and
  appliance devices from `devices.csv` (gitignored and dockerignored like `machines.toml`;
  `devices.example.csv` is the committed template) become one-component SBOMs `net:<name>`
  with the device's NVD CPE. `config.load_machines` loads the list too, so the asset
  context of `net:` projects reaches ranking, reports and finding-watch; every device is
  flagged `vendor` (the list's `vendor` column is the NVD vendor name). Uploads use
  `DT_API_KEY`, like `github-sboms`; re-upload at least daily or `prune` retires them.
- `prune` (`vulnflow/prune.py`, run by every `dt2dojo` round) carries analyses to new project
  versions and deactivates stale ones with its own team `vulnflow-maintenance`
  (`DT_MAINTENANCE_API_KEY`). The glue team `vulnflow` stays read-only: don't give it
  `VULNERABILITY_ANALYSIS` or `PORTFOLIO_MANAGEMENT`.
- Duplicates (`vulnflow/duplicates.py`, every `dt2dojo` round after `prune`, maintenance
  key): OSV's PyPI data has a PYSEC and a GHSA record per issue, so DT makes two findings.
  `dt-bootstrap` turns on OSV `aliasSyncEnabled` (with one full mirror run the first time);
  findings whose ids alias each other on one component are an alias group, one stays open
  and the rest are suppressed with state NOT_SET and a "Duplicate of" comment. Groups
  somebody triaged are left alone; `data/duplicates.json` records what vulnflow suppressed.
  `stats` counts per alias group via the same `alias_groups`.
- Fixes (#208, `vulnflow/fixes.py`, `vulnflow fixes`, the report's first findings section and
  the TUI's tab 5): open findings grouped by the change that closes them (Debian package on
  hosts, container image, dependency version), the rest counted. It works on any row with
  purl/source/tier (`findrows.FindingRow`, `report.OpenFinding`); osv.dev only with `--osv`.
  Never add a per-product upstream release lookup (it would show what we run). Carriers
  (#217): the agent's `add_carriers` records which apt/Homebrew package carries a bundled
  component and whether the host's own index has a newer version (`vulnflow:carrier`);
  `fixes.parse_carrier` moves a dependency fix to WAITING_RELEASE only when every row's
  carriers are known, current and from an index at most 7 days old.
  The start page's `/fixes` (#216, `webapp/vulnflow_web/fixes_view.py`) reads
  `data/fixes.json`, which every `dt2dojo` round writes (`vulnflow/fixfile.py`, findings as
  the reports, the round's Debian tracker, records through `ranking.VectorCache`); per team,
  so a viewer sees only their teams' places. The file is bind-mounted (rw into dt2dojo, ro
  into `web`, created by `glue_compose`): rewrite it **in place**, never rename; the reader
  retries a half-written file. Never give `web` the tracker, `data/` or a DT key for this.
  Each fix links upstream (`vulnflow/purllinks.py`: a fixed mapping from purl, image name
  and the image's OCI labels, which the agent keeps in its `vulnflow-image` data component)
  and to our tools (built by `fixes_view.Tools` from the page's browser-facing URLs). Never
  fetch anything to find a link; a label is shown only as an absolute http(s) URL.
- Go reachability (#211, `docs/reachability.md`): with `govulncheck = "<path>"` on a host in
  `machines.toml`, the agent's `go_check` runs govulncheck on each Go binary (offline, against
  the whole vulndb zip cached a day; never its online mode, which asks per module) and adds
  `vulnflow:govulncheck:*` properties; `vulnflow/goreach.py` (`go-reach`, dt2dojo round after
  brew-backports, only with `VULNFLOW_GO_REACH=1`) closes module/package level and reopens
  what it closed when a later scan says symbol. Never close on `symbol` or on a module with
  an unscanned binary.
- VEX (#212, `vulnflow/vex.py`): `vex export` writes our decisions as CycloneDX VEX with the
  latest comment as `detail` (read-only key); `vex import FILE` applies only `not_affected`/
  `false_positive` statements through `triage.apply_ignores` (maintenance key, ledger).
  Never use DT's own VEX upload (overwrites analyses, no ledger), never import `affected`,
  and never fetch VEX per image or package.
- Needs action (#209): every view opens on P1/P2 and KEV (`fixes.ACTION_TIER`): the reports'
  first section (`report.needs_action_section`: those fixes, and those findings without
  a fix except non-KEV Debian no-fix), `priorities` without `--all`, the TUI's default `p`
  filter. The long tail is counted; the weekly's "Patch speed" (`report.cadence_section`)
  reads first-seen dates that both report kinds keep in `report-state.json` (`cadence`).
- Unmapped Go advisories (#210, `vulnflow/gomap.py`): an OSV `GO-*` record with the Go
  database's "could not be automatically mapped" note is checked against the aliased GITHUB
  record's ranges in DT (through `ranking.VectorCache`, which keeps a record's PURL ranges
  next to its vector). Outside them, or none to check: P4 at most with the reason, and
  `disputed` lists it as UNMAPPED-GO. Unorderable versions count as affected; KEV is never
  capped; nothing is suppressed.
- Clients (#213, `vulnflow/compliance.py`): a host with `client = true` (default for
  `kind = "macos"`) gets patch compliance in the weekly report (macOS against Apple's newest
  release of its line from `gdmf.apple.com/v2/pmv`, fetched by the server only, trusting
  only the committed `vulnflow/certs/apple-root-ca.pem` after a fingerprint check, cached a
  day and kept when Apple is away; Homebrew's own `outdated` count from the agent's
  `vulnflow-client-status` data component). Its findings that are neither KEV nor P1
  (`compliance.is_hidden`) stay out of DefectDojo (`client_fpf`, ranked once there so
  finding-watch still sees them), `priorities` (unless `--all`), the TUI (unless `c`) and
  the reports' Needs action, new findings and patch speed. Never ask Apple or Homebrew per
  package or per host.
- DT metrics: DT 5.2.2 recalculates a project's metrics about once a day (the hourly task
  skips projects with a row for today), so a `dt2dojo` round that wrote analyses (prune,
  triage rules, duplicates) ends with `jobs.refresh_metrics` (maintenance key,
  PORTFOLIO_MANAGEMENT); otherwise the dashboard lags a day behind DefectDojo. Manual writes
  (`ignore`, `unignore`, the TUI's mark) do the same for the projects they touched with
  `triage.refresh_touched_metrics` (admin session).
- Go modules have no CPE in DT (#196): `drop_go_cpe` in the agent's `merge_boms` and
  `clients.drop_go_cpes` in `DependencyTrack.upload_bom` (every vulnflow upload) remove the
  `cpe` and syft's `syft:cpe23` properties of `pkg:golang` components; NVD matched them by
  name against other products and version schemes, OSV covers them by purl. Keep both in step.
- Homebrew backports (`vulnflow/brewfix.py`, `brew-backports`, every `dt2dojo` round after
  `debian-auto`): the agent keeps Homebrew's version without `_N` for NVD and adds
  `vulnflow:homebrew:revision` / `vulnflow:homebrew:resolves` (the installed formula's
  `resolves` lines, read from the Cellar, no network); findings whose id or alias is listed
  become NOT_AFFECTED (CODE_NOT_PRESENT). Never fetch formulae per package: that would tell
  GitHub what the hosts run.
- Debian tracker verdicts (`vulnflow/debauto.py`, `debian-auto`, every `dt2dojo` round
  between `prune` and the triage rules, maintenance key): a package update is a new DT
  component, so the round marks `fixed` rows NOT_AFFECTED and carries a person's accepted
  `no-fix` risk (an EXPLOITABLE "Debian tracker:" ledger entry) to the new version only
  while package, release, urgency (not higher) and review date still hold. It never
  accepts a risk nobody accepted. The tracker is parsed only when a Debian component has a
  CVE finding (~2 s, a few hundred MB per round).
- Triage rules (`[triage.<name>]` in `machines.toml`, `config.TriageRule`, `vulnflow/rules.py`,
  every `dt2dojo` round between `prune` and duplicates): reviewed decisions applied
  unattended through `triage.apply_ignores` (same ledger as `ignore`: dt2dojo bind-mounts
  the host's `data/ignored.jsonl` over the one in its volume, with the operator's group
  (`group_add`), and `glue_compose` creates the file group-writable first, #181; don't
  give the container its own ledger again, the host-side readers wouldn't see it). Parsing is strict on
  purpose (reason and `review_by` required, at most a year ahead); KEV is skipped unless
  `allow_kev`. The comment carries `rule triage.<name>` (the report's "Closed by triage
  rules" reads it from the ledger) and "review by", which `prune` uses to reopen.
- The operator's hosts and groups, and the detailed OpenCVE subscriptions
  (`[subscriptions.<team>]`, merged into the teams by `sync`/`opencve-bootstrap`/
  `suggest-subscriptions`), are in `machines.toml` (repo root), which is gitignored and
  dockerignored like `.env`; only `machines.example.toml` with placeholders is committed. Never
  put real host names in tracked files: the repository is public.
- `upstream/` (clones), `data/` and `.env` are gitignored and only exist at runtime.
- People log in through tsidp (the tailnet login as OIDC), which runs outside vulnflow
  (`reuteras/stack-tsidp` on hetzner, clients declared in its `clients.json`). Roles come
  from `[access.*]` in `machines.toml` (`config._access`, strict) as `groups` claim values;
  `access-policy` (`vulnflow/access.py`) prints the tailnet grants and never edits the
  policy. Service accounts, upload keys and one break-glass admin per service stay local.
- Glue containers never get the whole `.env`: `web` has an `environment:` list, the receiver
  and dt2dojo `data/glue/<service>.env`, written by `vulnflow glue-env`
  (`vulnflow/envscope.py`) before every `glue_compose` call. A new setting goes into
  `SERVICE_KEYS` (or `HOST_ONLY`); a test fails until it is listed.
- `stacks/opencve/bootstrap_org.py` runs *inside* OpenCVE's webserver container via
  `manage.py shell`; it is not importable from `vulnflow` and is excluded from mypy.

## Checks: pre-commit locally, everything else in CI

Locally, only the pre-commit hooks run (`.pre-commit-config.yaml`, the same set as the
owner's other Python repos):

```sh
uvx pre-commit@4.7.0 install          # once per clone
uvx pre-commit@4.7.0 run --all-files  # what the hook runs on commit
```

That covers file hygiene, `ruff-check` + `ruff-format`, editorconfig, betterleaks (secrets)
and markdownlint. **Do not** run mypy, pytest, super-linter or OSV-Scanner locally as a
commit gate; they run in CI and you read the results there (`gh pr checks`,
`gh run watch`). This repo-level rule overrides any global "run the full suite before
committing" instruction.

| Workflow | What it checks |
| --- | --- |
| `.github/workflows/linter.yml` | super-linter (slim) + a separate `uv run mypy` job |
| `.github/workflows/tests.yml` | `ruff check` + `pytest` on Python 3.11–3.15 |
| `.github/workflows/osv-scanner-scheduled.yml` | OSV-Scanner on push to main and nightly |
| `.github/workflows/osv-images.yml` | OSV-Scanner on the built `deploy/Dockerfile` image (PRs touching a Dockerfile, main, every 4 h); fails on fixable vulnerabilities |

`osv-images` reads `.github/osv-scanner/osv-scanner.toml`: ignores only for vulnerabilities
that no upstream release fixes yet and that don't apply to how vulnflow uses the binary
(today: two in the cosign binary). Each needs a reason and an `effectiveUntil` date; adding
one is the owner's call. Remove the entry when a bump brings the fix.

Things that keep CI and the hooks in agreement. Don't undo them without a reason:

- `linter.yml` sets `LINTER_RULES_PATH: .`, `PYTHON_RUFF_CONFIG_FILE: pyproject.toml` and
  `MARKDOWN_CONFIG_FILE: .markdownlint.json`. Without that, super-linter runs ruff with its
  bare template, which in ruff 0.17 enables a broader default rule set (BLE001, TRY004,
  PIE810…) and ignores the `S` rules, so the `noqa: S…` comments become RUF100 errors.
- `VALIDATE_SHELL_SHFMT: false` (as in the owner's other repos) and there is no
  `.editorconfig`: adding one would make editorconfig-checker enforce indent multiples on
  the hand-aligned continuation lines.
- `VALIDATE_PRE_COMMIT: false`: the hooks run locally, and inside super-linter
  markdownlint-cli's npm-from-git install fails (EALLOWGIT).
- super-linter also runs dotenv-linter (keys in `.env.example` sorted within each
  blank-line-separated section), codespell (`.codespellrc` whitelists `cna`), and
  Checkov/Trivy on `deploy/Dockerfile` (needs a `HEALTHCHECK`; `dt2dojo` disables it in
  compose).
- `ruff==` in `pyproject.toml` `[dependency-groups] dev` and the ruff-pre-commit `rev` must
  be the same version; bump them together.
- Secret scanning: tests generate dummy credentials at runtime (`secrets.token_hex`)
  instead of `password="..."` literals; betterleaks flags those even in tests.
- pre-commit needs a git repository. Before the first `git init`, run the hooks on a
  `git init`-ed copy in a scratch directory.

## Versions and dependencies

- Standard library only is a hard rule for one thing: the client agent
  (`scripts/vulnflow-agent.py`), which runs on servers and laptops we don't control the
  Python of (down to macOS's 3.9) and must stay one file.
- Elsewhere, use the best tool for the job, with the supply-chain rules below (exact pins,
  committed lockfile, cooldown, no install hooks; every dependency has to earn its place).
  Mind where code runs: `vulnflow.sh` runs `python3 -m vulnflow` on the server host with the
  system Python and no venv (bootstraps, `env-set`, `sync`, reports, the TUI), so a
  dependency in the `vulnflow` package needs those commands moved into a container or a
  venv first. A container-only service (e.g. the #140 web app) can take pinned dependencies
  in its own image and lockfile, which Dependabot and `osv-images` then cover.
- Today `vulnflow` has no runtime dependencies; dev tools are exact pins in
  `pyproject.toml`, and `uv.lock` is committed and must stay in sync (`uv lock --check`).
- **Cooldown:** pick the newest release that is at least 7 days old (packages, pre-commit
  revs, action SHAs, container images, upstream git tags). Then read the notes of every
  newer release. If one contains a security fix (CVE/GHSA, auth/permission, XSS/injection,
  session handling, patched dependency or base image), stop and ask the owner which version
  to use. Dependabot uses the same 7-day cooldown.
- Dependabot covers uv, GitHub Actions, pre-commit, `deploy/Dockerfile` and the
  Dependency-Track images (tags are written out in
  `stacks/dependency-track/docker-compose.yml` on purpose; `${VAR}` tags are invisible to
  Dependabot). `DD_REF` and `OPENCVE_REF` in `.env.example`, and the valkey and postgres
  images pinned ahead of `DD_REF` in `stacks/defectdojo/override.yml`, are bumped by hand
  (keep postgres at the same tag as the Dependency-Track and Mattermost stacks, which
  Dependabot bumps). `vulnflow check-updates`
  (`vulnflow/upstreams.py`, from the daily email report) reports when one is due;
  `./vulnflow.sh upgrade` deploys a merged pin after a database dump; `upgrade auto`
  (the server's update script, after `git pull` and `glue-up`) does that for every stack
  whose compose images (`Config.Image`, read from the repository's files) or refs differ
  from what runs (`upstreams.upgrade_plan`), mails the result, never does a postgres major
  version and exits 1 on anything a person must see.
- Container images use exact tags (with a digest where Dependabot can keep it), never
  floating ones such as `postgres:18-alpine`, so builds are reproducible and every bump
  arrives as a reviewable Dependabot PR. The one exception is Chainguard's free images,
  which only publish `latest`: there the digest is the pin.
- `deploy/Dockerfile` and `deploy/web/Dockerfile` build a uv-managed Python (and the web
  venv) on Debian and run it on `cgr.dev/chainguard/glibc-dynamic`: no shell, package
  manager or coreutils, so no Debian findings. The Python patch release (and its OpenSSL)
  comes with the pinned `ghcr.io/astral-sh/uv` image; `UV_PYTHON` holds the minor. Nothing
  may `exec` a shell in these containers (`fetch_data_file` uses the image's python), and
  the web image's bind address is in `deploy/web/gunicorn.conf.py`.
- Actions are pinned by commit SHA with a `# vX.Y.Z` comment. For annotated tags, resolve
  the tag object to its commit (`gh api repos/<o>/<r>/git/tags/<sha>`).

## Bootstrap invariants

- `./vulnflow.sh setup` must stay unattended end to end: no prompts, no UI steps. It chains
  `init`, `check`, `dtrack-up`, `dojo-up`, `opencve-prepare`, `opencve-start`,
  `opencve-bootstrap`, `vulnflow sync --create-projects` and `status`, and relies on each step
  being safe to rerun so a rerun resumes after a failure.
- `opencve-start` runs upstream `install.sh` subcommands (`init-docker-stack`,
  `clone-repositories`, `import-opencve-kb`, `start-opencve-dag`) instead of `start`, whose
  last step is an interactive `createsuperuser`; it re-implements upstream's
  `verify-container-versions`. When bumping `OPENCVE_REF`, diff the `start)` case in
  upstream `docker/install.sh` and mirror any new steps.
- `opencve-prepare` patches upstream's `scheduler/Dockerfile` to pin `celery`/`kombu`
  (`opencve_pin_celery` in `vulnflow.sh`; Celery 5.7 breaks Airflow 2.10.4, opencve/opencve#810).
  It restores the file before each checkout and skips itself once upstream's
  `requirements.txt` pins celery. Remove it when an `OPENCVE_REF` with the fix is adopted.
- OpenCVE single sign-on (#143): `opencve_sso_env`/`opencve_sso_settings` in `vulnflow.sh`
  add allauth's OpenID Connect provider `tsidp` to the marked `settings.py` block, with the
  adapter `stacks/opencve/vulnflow_sso.py` (mounted by the overlay; sign-up only with a
  `vulnflow-*` claim, organisation role from the claims, no linking by email). The client
  secret goes to OpenCVE's `conf/.env`, never to `settings.py`. Invalid values fail closed
  (no SSO settings). When bumping `OPENCVE_REF`, check the allauth version, the adapter
  hooks it overrides, `Membership` roles, and the callback path (`settings/oidc/<id>/...`).
  allauth builds the callback from the request: `ACCOUNT_DEFAULT_HTTP_PROTOCOL = "https"` in
  the block, and `opencve_nginx_host` patches upstream's nginx template to `Host $http_host`
  (its `$host` drops the port); check both still hold after a bump.
- `opencve-prepare` also patches upstream's `web/Dockerfile` to upgrade Django to the latest
  5.2 LTS patch release after the requirements install (`opencve_pin_django`; v3.1.0 pins
  5.2.11). It skips itself once upstream pins that version or newer. Bump
  `OPENCVE_DJANGO_PIN` for new 5.2.x releases; remove it when `OPENCVE_REF` catches up.
- `opencve-prepare` also replaces upstream's shared Airflow Fernet key and webserver
  `secret_key` and binds OpenCVE's ports to 127.0.0.1 (`opencve_harden_airflow`). A key
  change on an existing install needs `opencve_reset_airflow_connections` (SQL delete of the
  two Airflow connections before `init-docker-stack`): `airflow connections delete` can't
  decrypt them. When bumping `OPENCVE_REF`, check the default Fernet key, the `ports:` lines,
  the connection names in `set-airflow-connections`, and that nothing else is encrypted.
- Every bootstrap (`dt-bootstrap`, `dd-bootstrap`, `opencve-bootstrap`) is idempotent and
  only replaces a key/token when the one in `.env` no longer works.
- Secrets never go on a command line: values go to `.env` through
  `python -m vulnflow env-set` (KEY=VALUE on stdin) or `bootstrap.set_env_values`, which
  keep the file at mode 600. The OpenCVE shell script gets its inputs as a JSON line
  prepended on stdin.
- Upstream endpoints/behaviour the bootstraps rely on are listed, with the version they
  were checked against, in the docstrings of `vulnflow/bootstrap.py` and
  `vulnflow/clients.py` and in `docs/development.md` "Verified vs assumed". When bumping
  DT, `DD_REF` or `OPENCVE_REF`, re-check those against the new upstream source and update the docstrings.
  Check against a clone of the **exact tag** (`git clone --depth 1 -b <tag>`), never `master`:
  OpenCVE's master differs from v3.1.0 in exactly the parts we use (SSRF allow-list,
  automations).
- Networking: `dt2dojo` uses the host network; the receiver is on a bridge network,
  published on 127.0.0.1, and attached to `opencve_default` as `vulnflow-receiver` by
  `deploy/docker-compose.glue-opencve.yml`. OpenCVE v3.1.0's API rejects private webhook
  URLs (no allow-list; that arrives after v3.1.0), so `stacks/opencve/bootstrap_webhooks.py`
  writes the notification and its alert automation with the ORM. In v3.1.0 notifications
  only fire through an automation's `send_notification` action.
- Reboots: every long-running container has `restart: unless-stopped` (DT and glue in our
  compose files, DefectDojo in `stacks/defectdojo/override.yml`, OpenCVE in
  `stacks/opencve/docker-compose.override.yaml`, which `opencve_overlay` copies next to
  upstream's compose file where `docker compose` loads it by itself). One-shot jobs
  (DefectDojo `initializer`, OpenCVE `airflow-init`) keep none. When bumping a stack, check
  that new long-running services get the policy.
- The OpenCVE overlay also replaces upstream's `redis/redis-stack:latest` (not rebuilt since
  2025-11) with an exact `redis:8.x` tag. OpenCVE needs the JSON module, built into Redis 8.
  When bumping `OPENCVE_REF`, check the redis service and any new Redis module commands
  (`json()`, `ft()`, `ts()`) in upstream's code.
- Optional local chat: `stacks/mattermost` (compose project `vulnflow-chat`, Mattermost
  Team Edition + postgres), started by `./vulnflow.sh chat-up`, not by `setup`. The receiver
  joins its network through `deploy/docker-compose.glue-chat.yml`, and `mm-bootstrap`
  writes `VULNFLOW_CHAT_WEBHOOK` as `http://mattermost:8065/hooks/<id>`. Senders off that
  network (dt2dojo on the host network, `vulnflow.sh`'s `vulnflow` on the host) get
  `VULNFLOW_CHAT_HOOK_BASE=http://127.0.0.1:<MM_PORT>` (overlay, wrapper) and
  `receiver.reachable_hook` rewrites the base; never put it in `.env` (the receiver reads it). Keep its phone-home settings off when bumping it.
- Exposure: every published port binds to 127.0.0.1, and the target server is reachable
  only over Tailscale. Browser access is `tailscale serve` (HTTPS, tailnet only), driven by
  `VULNFLOW_TS_HOST` (`ts_*` functions in `vulnflow.sh`), never `0.0.0.0` ports or `funnel`.
  Every service has its own tailnet port (OpenCVE `OPENCVE_TS_PORT`, 8480); 443 is the start
  page (glue service `web`, 127.0.0.1:`VULNFLOW_WEB_PORT`): `webapp/vulnflow_web` (Flask +
  Authlib, its own image `deploy/web/Dockerfile` and lock `webapp/uv.lock`, exported with
  hashes to `webapp/requirements.txt`; CI checks they match). Cards from the browser-facing
  URLs in `.env` (`_start_page_services`, `vulnflow/web.py`'s helpers); login through tsidp,
  roles from the `groups` claim, never tailscale serve's identity headers; every POST needs
  the session's CSRF token; no scripts, strict CSP. It gets only the settings it shows, its
  own two secrets and a read-only DT key (`DT_WEB_API_KEY`, team `vulnflow-web`:
  VIEW_PORTFOLIO + VIEW_VULNERABILITY) for its dry runs (`webapp/vulnflow_web/checks.py`),
  on DT's network through `docker-compose.glue-dtrack.yml`. Never give it a key that writes. A new browser-facing service gets a card there. It is the only
  writer of `machines.toml` (config-admins, forms per section, `webapp/vulnflow_web/store.py`):
  preview with diff, saved only if `config.load_machines` accepts it, tomlkit so untouched
  sections and comments stay, **in place** (dt2dojo and the receiver bind-mount the single
  file read-only, which pins the inode: never write-temp-and-rename it), the previous version
  in `data/config-history/` and an audit line. It runs as the operator's uid for that.
  A form changes only the fields it submitted.
  `tailscale serve` can't serve a file or directory for a non-root operator, so every serve
  target is a 127.0.0.1 port. `VULNFLOW_TS_MODE=services` (#142) puts OpenCVE, the DT UI/API,
  DefectDojo and Mattermost on Tailscale Service names instead (`ts_service_url`,
  `ts_services`, `tailscale serve --service=svc:<name>`; removed with `serve drain`/`clear`);
  the start page and the agents' DT API port stay on the node. Every browser-facing URL goes
  through `ts_service_url`; `ts_serve on` removes the other mode's entries first.
  The serve setup also writes the browser-facing URLs (`DT_PUBLIC_API_URL`, `DD_SITE_URL`,
  `DD_CSRF_TRUSTED_ORIGINS`, `OPENCVE_URL`) and a marked block in OpenCVE's local
  `settings.py` (`CSRF_TRUSTED_ORIGINS`, `WEB_BASE_URL` with Airflow's
  `AIRFLOW__OPENCVE__WEB_BASE_URL` in `docker/.env`, and always its own `SESSION_COOKIE_NAME` /
  `CSRF_COOKIE_NAME`: cookies don't separate by port, and DefectDojo uses Django's default
  names on the same host). When bumping a stack, check its `ports:` lines and
  whether a new browser-facing service needs a serve entry; `check_exposure` flags
  listeners outside loopback/tailnet.

## Tests

`tests/test_vulnflow.py` is fully offline: all HTTP goes through `FakeTransport` or a
stateful fake (`FakeDT`) that injects into the clients' `transport=` parameter. New API calls
get a test with such a fake that asserts the exact path and body. Don't add network-dependent
tests or test plugins without asking.

## Gotchas

- The Docker daemon may not be reachable where agents run. `docker compose config`
  validates compose files without it; say explicitly when something could not be run
  against the real services.
- Docker runs the containerd image store: `up -d` can keep a container on the old build
  of a rebuilt image, and `docker system prune` then deletes that image under it. After
  `up -d` of a stack we build (glue, OpenCVE) call `recreate_stale <compose-fn>`; it
  recreates only containers of images that project built.
- `vulnflow.sh` must work with both GNU and BSD (macOS) tools: use `sed -i.bak … && rm`, not
  `sed -i`.
