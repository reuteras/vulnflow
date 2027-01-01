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
  scans to the root instance. The one addition (#225, owner's decision): it copies the
  images' Go binaries out of running containers (`docker cp`, never exec) and runs
  govulncheck on the copies as `nobody`, or as the binary's owner, never as root
  (`container_go_check`); for rootless podman every step runs as that user (root never
  parses what a user made). And a root sampler (`--sample`, `vulnflow-agent-sample.timer`,
  on every host whose bundle scans containers) reads container processes'
  `/proc/<pid>/maps` and writes only `/var/lib/vulnflow-agent/loaded.json`: no syft, no
  copy, no key; the daily run (user or root) maps the paths to packages. Each host has its own DT team
  `agent-<host>` with only `BOM_UPLOAD` + `PROJECT_CREATION_UPLOAD`, and DT's portfolio access
  control (`dt-acl`, `machines.acl_wanted`) limits it to its own projects. Mapping needs the
  admin login on the host: never give a container's key `ACCESS_MANAGEMENT*` (it can mint
  keys for any team). A container project's version is `<tag>+<host>` (the agent's
  `project_version`), so the same image on two hosts is two projects and `acl_wanted` maps
  a host only to its own; a version without `+` is a legacy shared project (old agents).
- Subsystems: the details of each one (what it does, which `dt2dojo` round step runs it,
  which key it uses) are in [docs/agents/subsystems.md](docs/agents/subsystems.md). Read
  the entry before changing one. The rules that must hold everywhere:
  - TUI (`vulnflow/tui.py`): marking goes through `triage.apply_ignores` like `ignore`.
  - Email reports (`vulnflow/report.py`): mailed with the host's `sendmail`; no SMTP code or
    credentials in vulnflow.
  - Chat channels (`receiver.route_channels`) and `finding-watch` (`vulnflow/findwatch.py`).
  - KEV (`vulnflow/kevwatch.py`): always match a finding's id **and its aliases**
    (`intel.kev_id` / `intel.vuln_ids`). Never test `vulnId in kev` alone.
  - Phone triage (`webapp/vulnflow_web/triage_view.py`, `vulnflow/triagequeue.py`): `web`
    never gets a key that writes.
  - Tab completion (`vulnflow/completion.py`): a new `vulnflow.sh` command with fixed
    arguments needs an entry in `SCRIPT_ARGS`.
  - Newsletters (`vulnflow/news.py`): feeds are downloaded whole and filtered locally; never
    add a request that carries a team's keywords, products or CVEs.
  - Devices (`vulnflow/devices.py`): `devices.csv` is gitignored; only the example is committed.
  - `prune` (`vulnflow/prune.py`) uses team `vulnflow-maintenance`. The glue team `vulnflow`
    stays read-only: don't give it `VULNERABILITY_ANALYSIS` or `PORTFOLIO_MANAGEMENT`.
  - Duplicates (`vulnflow/duplicates.py`): groups somebody triaged are left alone.
  - Fixes (`vulnflow/fixes.py`, `fixfile.py`, `webapp/vulnflow_web/fixes_view.py`): never add a
    per-product upstream release lookup or fetch anything to find a link; rewrite
    `data/fixes.json` **in place**, never rename; never give `web` the tracker, `data/` or a
    DT key for this.
  - SBOM properties as evidence (`go-reach`, `brew-backports`, the sampler's never-loaded):
    only on an agent's project (`machines.agent_project`; anyone else's properties are the
    uploader's claim), and what they decide never leaves its project: no carry-forward, no
    alias copy (`triage.sbom_claim`). DT doesn't show a project's teams without
    ACCESS_MANAGEMENT, which no round key gets. Security audit 2026-12-08.
  - Loaded libraries (the agent's `loaded_component`, holdback's slimming): advice only,
    never a reason to hold a finding back (owner's decision 2026-12-20: samples miss what
    loads now and then, lazily or through dlopen). The never list leaves out language
    packages and what an on-demand program, module or plugin could load
    (`PackageFiles.on_demand`). A change to what `never` means bumps `LOADED_RULE` in the
    agent and in `holdback.py` together.
  - Go reachability (`vulnflow/goreach.py`): never govulncheck's online mode; never close on
    `symbol` or on a module with an unscanned binary; reopen its own closures when the
    evidence goes (no `scanned` any more), but not on a DT error or 404. A container
    verdict must hold for every container of the image (`container_go_check`'s `cids`).
  - VEX (`vulnflow/vex.py`): never DT's own VEX upload, never import `affected`, never fetch
    VEX per image or package.
  - Needs action (`fixes.ACTION_TIER`) and unmapped Go advisories (`vulnflow/gomap.py`: KEV is
    never capped, nothing is suppressed).
  - NVD data errors (`disputed.old_macos_reason`): the only cap that applies to KEV (owner's
    decision 2026-12-27). Only for a CVE over 2 years old that NVD lists for every version
    but only on exact macOS versions, on an agent's host project with a newer macOS.
    Don't widen it to plain ANY-VERSION (`rsa` CVE-2023-49092 is real); nothing is suppressed.
  - Clients (`vulnflow/compliance.py`): never ask Apple or Homebrew per package or per host.
  - Held back (`vulnflow/holdback.py`): never hold back KEV, never write to DT or suppress
    for it; tag what the re-import closes in DefectDojo in the same round;
    `data/held-back.json` is rewritten **in place**.
  - DT metrics: a round that wrote analyses ends with `jobs.refresh_metrics`; manual writes
    call `triage.refresh_touched_metrics`.
  - Package CPEs: `drop_pkg_cpe` (agent) and `clients.drop_pkg_cpes` (`NO_CPE_PURLS`) stay in step.
  - Homebrew backports (`vulnflow/brewfix.py`): never fetch formulae per package.
  - Debian tracker (`vulnflow/debauto.py`): never accepts a risk nobody accepted, except
    with `VULNFLOW_DEBIAN_ACCEPT=1` what Debian itself calls minor (owner's decision
    2027-01-01): never P1/P2, KEV, unassessed, already triaged or reverted findings.
  - Post-quantum readiness (`vulnflow/pqc.py`): versions from the SBOMs only, no lookup per
    product or host; a new rule in `LIBRARIES` names the release notes it was checked against.
    Host crypto facts (agent `add_crypto`, `crypto = true`): read as the agent's user, nothing
    connects anywhere except `tls_ports` (off by default: one handshake per listed port to
    127.0.0.1, never another address, nothing sent), never a private key (a file with one in
    it is skipped whole), never in the root instance; the server reads them only from an
    agent's own host project. `data/pqc.json` is rewritten **in place**.
    cdxgen (crypto in code): only in the Forgejo workflow, exact version and sha256, never
    with the DT key in its step, never with installs on. Device crypto (`devices.csv`'s
    `crypto` column): by hand only, nothing scans or connects to a device.
  - Crypto in dependencies (`vulnflow/opencbom.py`): opencbom's bulk data files only, whole
    and matched locally; never run their code (`npx opencbom`), never their per-package
    lookup or API. A hint, never a finding.
  - Triage rules (`vulnflow/rules.py`): dt2dojo writes the host's bind-mounted
    `data/ignored.jsonl`; don't give the container its own ledger again.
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

Required on `main` (ruleset `required-checks`, matched by job name; Dependabot auto-merge
waits for them): `Checks passed` (all of `tests.yml`), `mypy` and `super-linter` (both in
`linter.yml`). Renaming one of these jobs means changing the ruleset too.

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
  Dependabot bumps). So are syft and cdxgen (with both sha256) in `deploy/forgejo/sbom.yml`,
  which repositories copy. `vulnflow check-updates`
  (`vulnflow/upstreams.py`, from the daily email report) reports when one is due;
  `./vulnflow.sh upgrade` deploys a merged pin after a database dump; `upgrade auto`
  (the server's update script, after `git pull` and `glue-up`) does that for every stack
  whose compose images (`Config.Image`, read from the repository's files) or refs differ
  from what runs (`upstreams.upgrade_plan`), mails the result, never does a postgres major
  version and exits 1 on anything a person must see. It also rebuilds OpenCVE's own images
  without the cache every `VULNFLOW_REBUILD_DAYS` (`opencve_rebuild`: dump, the old images
  kept as `:previous` and put back if the stack isn't healthy), since nothing else brings
  their Debian and base-image fixes.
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
- OpenCVE patches in `vulnflow.sh` (`opencve-start`, celery/Django pins, SSO, Airflow
  hardening, the redis overlay) and what to re-check when bumping `OPENCVE_REF`: see
  [.claude/skills/bump-upstream/SKILL.md](.claude/skills/bump-upstream/SKILL.md). Read it
  before touching those functions or any upstream pin.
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
  Authlib, its own image `deploy/web/Dockerfile` and lock `webapp/uv.lock`; the image build
  exports hashed requirements from the lock, and CI checks the lock). Cards from the browser-facing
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
