# Security audit, 2026-12-06

An independent security audit of this repository, done by an AI coding agent, recorded
here so the next one can build on it: what was looked at, what was found, what was
deliberately out of scope, and what to check next time.

- Date: 2026-12-06 (UTC)
- Commit audited: `50e9026` (`main`)
- Auditor: Vibe Code, model `zai-glm-5-3-flash-vibe-free` (Mistral AI). Automated agent,
  source review and dynamic checks in a sandbox; no access to a running vulnflow
  instance, so nothing below was validated against live traffic.
- Method: manual read of the security-critical code paths, targeted greps for known
  issue classes, the repo's own test suite and linters. No penetration testing, no
  fuzzing, no dependency-vulnerability scan beyond what CI already runs.

## Verdict

No high or critical findings. Two low-severity findings, fixed the same day (see
[Fixes from this audit](#fixed-the-same-day)). The code matches the threat model in
[security.md](../security.md) — the documented mitigations were verified in the source,
not taken on trust.

## Findings

### Fixed the same day

1. **Low — `/healthz` leaked the webhook queue depth** (`vulnflow/receiver.py`). The
   receiver answered `GET /healthz` with `{"status": "ok", "queued": N}` without the
   token. The receiver's one untrusted attachment is OpenCVE's docker network (the
   webhook), so a compromised OpenCVE container could observe processing volume and
   backlog. Fixed: `status` stays open for the Docker healthcheck (which sends no
   token); `queued` is only sent when the `X-Vulnflow-Token` header matches.
2. **Low — default HTTP response cap was 512 MB** (`vulnflow/net.py`,
   `MAX_RESPONSE_BYTES`). Any `Http` client that does not set `max_bytes=` (the KEV,
   EPSS and CIRCL enrichers among them) would read up to 512 MB into memory from
   whatever the far end sends. A hostile or hijacked enrichment endpoint could balloon
   the read-only receiver container's memory. Fixed: default lowered to 64 MB. The
   audit's first version of this fix assumed VulnCheck's KEV index was the largest
   download; it is not. Debian's tracker export (`vulnflow/debian.py`) is ~98 MB
   (2026-12), so that fix would have failed every tracker download: a new install
   could not run the Debian step, and an existing one would have kept using an
   ever-older cached copy, with only a warning in the log. The bulk downloads now set
   their own `max_bytes=`: the Debian tracker 512 MB, NVD's yearly feeds
   (`vulnflow/disputed.py`, ~26 MB gzipped) 256 MB, news feeds 10 MB. A test keeps
   the first two above their known sizes.

### Informational, not fixed (documented trade-offs)

1. **`machines.toml` is written in place, not atomically**
   (`webapp/vulnflow_web/store.py`). Deliberate: read-only bind mounts pin the inode,
   so a write-to-temp-and-rename would leave dt2dojo and the receiver reading the old
   file forever. A crash mid-write can truncate the file; recovery exists because the
   previous version is written to `data/config-history/` (700/600) *before* the
   overwrite. A future improvement: write the new content to a temp file, fsync it,
   then copy it into the pinned inode — same inode, crash-safer.
2. **Accepted risks that live in the docs, not the code** — verified they are stated
   where an operator will read them: a forged SBOM from a compromised GitHub release is
   accepted unless `verify` (keyless cosign) is configured; whoever can write
   `data/triage-requests.jsonl` (the web container, the operator) can suppress any
   finding, which is why the web container gets `cap_drop: [ALL]`, a read-only
   filesystem and exactly one writable file.

## What was checked (and held up)

- **Webhook receiver** (`vulnflow/receiver.py`): constant-time token compare, token
  length enforced at startup, body-size cap with correct `413`, single strict path,
  bounded queue with `503` backpressure, per-request socket timeout, processing on a
  background worker, no header reflection.
- **Start page** (`webapp/vulnflow_web/`): OIDC through tsidp with PKCE S256, state,
  nonce and JWKS verification (via Authlib); fail-closed when the SSO environment is
  incomplete; CSRF token on every POST compared in constant time; session cookie
  Secure/HttpOnly/SameSite=Lax/8 h and cleared before a privilege grant; strict CSP
  with no scripts; 1 MB request cap; reverse-proxy identity headers never trusted.
- **Path traversal**: the one user-controlled filename (`/config/history/<name>`) is
  regex-validated before use; no `send_file`/`send_from_directory`/`|safe`/`Markup`
  anywhere; templates use Jinja's default escaping.
- **Least privilege**: the web key is read-only DT (`VIEW_PORTFOLIO`,
  `VIEW_VULNERABILITY`); triage decisions go through an append-only queue re-validated
  by dt2dojo; per-host agent teams get upload-only permissions scoped by DT portfolio
  ACL; ACL mapping only with the admin login, never a container key; the glue team
  stays read-only; `prune` has its own maintenance team.
- **Secrets handling**: `.env` mode 600 and atomically replaced, values validated
  against a safe charset before writing (bash sources the file); secrets travel via
  stdin and `.env`, never argv; per-service env slices (`envscope.py`) so no container
  sees the whole `.env`; no committed secrets (pattern grep for key formats and
  high-entropy assignments); `data/`, `machines.toml` and `.env` gitignored and
  dockerignored.
- **SSRF and redirects** (`vulnflow/net.py`): credentials only to the client's own
  origin, cross-origin redirects strip non-safe headers, https→http redirects refused,
  GitHub release downloads pinned to `https://github.com/<repo>/releases/download/`,
  webhook URLs treated as secrets in logs.
- **Command execution**: no `eval`, `os.system` or `shell=True` in the repo;
  `subprocess` only with fixed argv (docker queries, cosign, agent tools).
- **The push agent's root split** (`scripts/vulnflow-agent.py`): as root, tools are
  only searched in `ROOT_PATH` and only when root owns every path component;
  untrusted tools run as their owning user; container config never gets
  `ACCESS_MANAGEMENT*`.
- **Container hardening** (`deploy/`): `read_only: true`, `cap_drop: [ALL]`,
  `no-new-privileges`, non-root UID, no docker socket mounted anywhere, all published
  ports on `127.0.0.1`, image digests pinned, webapp dependencies installed with
  `--require-hashes --only-binary`.
- **Injection into chat/mail/terminal** (`vulnflow/textsafe.py`): outside text is
  neutralized against mentions, Markdown links, escape sequences and bidi overrides.
- **XML parsing** (`vulnflow/news.py`): expat with entity-expansion limits; feeds
  downloaded whole and filtered locally (no per-team queries out).
- **Shell glue** (`vulnflow.sh`): `set -euo pipefail`; curl used only for status
  probes of localhost; systemd agent units pin `User=`; config files installed 600.
- **Tests and linters as run by CI**: `uv run pytest tests` (root) and
  `webapp/tests`, `ruff check` (bandit rules `S` included), `mypy` — all clean except
  two pre-existing, environment-specific failures in the audit sandbox (a root-owned
  `/usr/bin/npm` confusing the root-trust test; a report-state fixture). Neither is a
  product defect.

## What was not checked

- **The three upstream stacks themselves** (OpenCVE, Dependency-Track, DefectDojo,
  Mattermost) and their pinned versions: only vulnflow's overlays and how vulnflow
  talks to them. Upstream CVEs are CI's job (osv-scanner is configured).
- **A running instance**: no dynamic testing, no traffic capture, no verification that
  `vulnflow.sh check`'s listener warnings fire in practice; the tsidp side
  (`reuteras/stack-tsidp`) was taken as trusted.
- **Live secret hygiene on an operator's host**: `.env`, `data/agents/`, `data/ci/`
  permissions were reviewed as code; nothing was inspected on an actual installation.
- **Fuzzing and concurrency**: the receiver's threading (one worker, `ChannelSeen`
  file) was reviewed by reading, not exercised under load; no fuzzer was run against
  the webhook parser or the TOML loaders.
- **The full rule set** (`vulnflow/rules.py`, `ranking.py`, `priority.py`,
  `triagequeue.py` authorization matrix): reviewed for injection and privilege issues
  only, not for logic errors that would mis-tier a CVE — that is a correctness audit,
  not a security one.
- **DoS resilience beyond the receiver**: the webapp and CLI have no rate limiting;
  both are tailnet-only by design, which was accepted as the mitigation.

## Recommendations for the next audit

- Re-check the same invariants first — they are cheap and catch regressions: unauth
  endpoints, path traversal on any new route, `|safe` creeping into templates, secrets
  reaching argv or logs, and `envscope.py` staying in step with new `VULNFLOW_*`
  settings (its tests enforce that; keep them that way).
- Audit whatever runs with more privilege than it needs, not the other way round:
  this codebase's privilege splits (agent root/user, upload-only keys, read-only web
  key, maintenance team) are its real security boundaries, and new features tend to
  erode them quietly. A diff of the permission constants in `bootstrap.py` and
  `machines.py` against the previous audit is a good starting point.
- Exercise the trusted-boundary code dynamically next time: a short fuzz of the
  webhook parser (`receiver.make_handler`) and of `config.load_machines` (the strict
  loader that decides what a config-admin may save) would cover the two parsers where
  a logic bug is most likely and least visible to review.
- Verify the informational items (the in-place write and the documented accepted
  risks): if the in-place write of
  `machines.toml` ever gets an atomic alternative, re-check the bind-mount inode
  assumption that forced the trade-off.
- Keep the audit reproducible: record the commit, the date and the tool versions (the
  test suite, ruff, mypy) as done here, so a later auditor can tell a real regression
  from an environment artifact.
