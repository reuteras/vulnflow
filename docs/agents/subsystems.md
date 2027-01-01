# Subsystems

Details behind the subsystem index in [AGENTS.md](../../AGENTS.md). The rules
listed there apply; this file explains them.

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
  (`DT_MAINTENANCE_API_KEY`). It never carries a decision that rests on an SBOM property
  (`triage.sbom_claim`), and reopens such copies, and such originals outside agent projects
  (`_retire_claims`; the round passes `machines.agent_project`). The glue team `vulnflow` stays read-only: don't give it
  `VULNERABILITY_ANALYSIS` or `PORTFOLIO_MANAGEMENT`.
- Duplicates (`vulnflow/duplicates.py`, every `dt2dojo` round after `prune`, maintenance
  key): OSV's PyPI data has a PYSEC and a GHSA record per issue, so DT makes two findings.
  `dt-bootstrap` turns on OSV `aliasSyncEnabled` (with one full mirror run the first time);
  findings whose ids alias each other on one component are an alias group, one stays open
  and the rest are suppressed with state NOT_SET and a "Duplicate of" comment. Groups
  somebody triaged are left alone; `data/duplicates.json` records what vulnflow suppressed.
  A decision that rests on an SBOM property is never copied to an alias (go-reach and
  brew-backports match aliases themselves, and a copy would be outside their ledger).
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
  "Slim an image" (#225) is the remove-from-image kind of fix, from `data/held-back.json`
  (below); its findings were held back, so they are never in `fixes` too.
- Go reachability (#211, `docs/reachability.md`): with `govulncheck = "<path>"` on a host in
  `machines.toml`, the agent's `go_check` runs govulncheck on each Go binary (offline, against
  the whole vulndb zip cached a day; never its online mode, which asks per module) and adds
  `vulnflow:govulncheck:*` properties; `vulnflow/goreach.py` (`go-reach`, dt2dojo round after
  brew-backports, only with `VULNFLOW_GO_REACH=1`) closes module/package level on agent
  projects only (`trusted`, `machines.agent_project`) and reopens what it closed when a
  later scan says symbol, the module has no `scanned` any more, or the project is no
  longer an agent's. Never close on `symbol` or on a module with an unscanned binary, never
  outside an agent project, never carry or copy the decision (`triage.sbom_claim`). Container images (#225): `container_go_check` copies each image's Go
  binaries out of the running container (`docker cp -L … -`; podman's cp has no `-L`; tar read by data, never
  extracted by name; a path `docker diff` lists as added or deleted is unscanned, a changed one counts only with the image's build info, `same_build`) and runs govulncheck on the
  copies, in the root instance as `nobody` or the binary's owner, never root
  (`govulncheck_runner`); root's database is in `/var/cache/vulnflow-agent`. Rootless
  podman: every step as the container's user (`copy_out` with `pw`, `--extract-one`), the
  tar in root's directory handed over by descriptor, govulncheck only if root's own.
- Loaded libraries (#225 phase 3, the agent's `--sample`, `record_sample`,
  `loaded_component`): a root sampler (`vulnflow-agent-sample.timer`, every 2 h) records
  the files container processes map (`/proc/<pid>/maps`) per image ID in
  `/var/lib/vulnflow-agent/loaded.json`; the daily run maps them to the OS packages that
  ship a shared library (syft-json from the same scan) and uploads a `vulnflow-loaded` data
  component (`window`, `rule`, `judged`, `never:<n>` purls without qualifiers, or
  `unjudged`). Never judge a language package (it loads on import, maybe only on the request
  that needs it), a package that an on-demand program, module or plugin could load, itself or
  through the packages that depend on it (`PackageFiles.on_demand`: samples can't see what
  runs between them), a package without a shared library, an image without syft's
  dependencies, an image with a separate-program healthcheck, or a rootless podman image
  (root would parse the user's syft output). A change to what `never` means bumps
  `LOADED_RULE` in the agent and in `holdback.py`; the server ignores lists made by another
  rule. An image sampled 7 days that maps a new file starts the daily unit.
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
- NVD data errors on Macs (`disputed.old_macos_reason`, called by `ranking.rank_finding`):
  NVD's CVE-2007-6166 (QuickTime, in VulnCheck KEV) lists `safari:*` AND-ed with Mac OS X
  10.3.9-10.5.8; Dependency-Track ignores the AND, so every Safari was P1 KEV. The yearly
  index keeps those macOS versions (`macos_conditions`, `INDEX_FORMAT` 3). When all are of
  older release lines than the agent's host project (`macos-27.3.1`): P4, `Verdict.data_error`,
  and the lists don't count it as KEV. DefectDojo's `known_exploited` still follows the
  catalog and hold-back still never holds it back. Needs `VectorCache` (its `nvd`, offline:
  never a download in a round) and `machines` (`agent_project`); `/triage` on the start page
  has neither, so it still shows the threat tier. dt2dojo reads the host's `data/nvd`
  through a read-only mount.
- Clients (#213, `vulnflow/compliance.py`): a host with `client = true` (default for
  `kind = "macos"`) gets patch compliance in the weekly report (macOS against Apple's newest
  release of its line from `gdmf.apple.com/v2/pmv`, fetched by the server only, trusting
  only the committed `vulnflow/certs/apple-root-ca.pem` after a fingerprint check, cached a
  day and kept when Apple is away; Homebrew's own `outdated` count from the agent's
  `vulnflow-client-status` data component). Its findings that are neither KEV nor P1
  (`compliance.is_hidden`) stay out of DefectDojo (the hold-back reason `client`, below;
  finding-watch still posts them), `priorities` (unless `--all`), the TUI (unless `c`) and
  the reports' Needs action, new findings and patch speed. Never ask Apple or Homebrew per
  package or per host.
- Held back (#225, `vulnflow/holdback.py`): every `dt2dojo` round splits each project's FPF
  export (`HoldBack.split`) into what goes to DefectDojo and what can't affect us, with a
  reason from `REASONS`: `client` (above), Debian's `unimportant` urgency (the round's
  `DebianTracker`; if it can't load, everything is forwarded). Never `not-loaded`: what the
  sampler never saw loaded is slimming advice only (the image's
  `vulnflow-loaded` component, read once per container project and round, only on an
  agent's own project (`machines.agent_project`, as go-reach): 7 days, 3
  samples, never `unjudged` or another `rule`, only OS packages (`LOADED_PURLS`), counted
  per image as `never_findings`). Debian's
  `end-of-life` is never held back for any reason: those findings are to be handled or
  accepted. The file's `images` feed the slimming (`holdback.slimming`): the report's daily
  summary counts, `vulnflow fixes`' "Slim an image" block and `fixes.json`'s `slimming` for `/fixes`. KEV
  (id or alias) is never held back, and without a ranker nothing is. Every finding is
  ranked there once for the team, so finding-watch's record stays complete. The re-import
  then closes a held-back finding that was open in DefectDojo; `dojo_tiers.apply_tiers`
  tags it `vulnflow-held-back` + `held-back-<reason>` so the close doesn't read as fixed,
  and takes the tags off when it is forwarded again. The round writes `data/held-back.json`
  (bind-mounted like `fixes.json`, rewritten **in place**; failed projects and unlisted
  teams keep their entries; `since` per finding). `HeldRecord` is what the views read:
  finding-watch holds them (not `client`), the reports, `priorities` (unless `--all`), the
  TUI (unless `c`) and the fixes file leave them out and count them by reason. Nothing is
  written to DT and nothing is suppressed: DT's own dashboard still shows the raw count.
- DT metrics: DT 5.2.2 recalculates a project's metrics about once a day (the hourly task
  skips projects with a row for today), so a `dt2dojo` round that wrote analyses (prune,
  triage rules, duplicates) ends with `jobs.refresh_metrics` (maintenance key,
  PORTFOLIO_MANAGEMENT); otherwise the dashboard lags a day behind DefectDojo. Manual writes
  (`ignore`, `unignore`, the TUI's mark) do the same for the projects they touched with
  `triage.refresh_touched_metrics` (admin session).
- Go modules, Rust crates and Python packages have no CPE in DT (#196): `drop_pkg_cpe` in the
  agent's `merge_boms` and `clients.drop_pkg_cpes` in `DependencyTrack.upload_bom` (every
  vulnflow upload) remove the `cpe` and syft's `syft:cpe23` properties of the components whose
  purl starts with `NO_CPE_PURLS` (`pkg:golang/`, `pkg:cargo/`, `pkg:pypi/`); NVD matched
  syft's guessed CPEs by name against other products and version schemes (`tokio:tokio` got
  mio's CVEs, the `http-body` crate Perl's HTTP::Body), OSV covers them by purl. Keep both
  tuples in step (a test checks).
- Homebrew backports (`vulnflow/brewfix.py`, `brew-backports`, every `dt2dojo` round after
  `debian-auto`): the agent keeps Homebrew's version without `_N` for NVD and adds
  `vulnflow:homebrew:revision` / `vulnflow:homebrew:resolves` (the installed formula's
  `resolves` lines, read from the Cellar, no network); findings whose id or alias is listed
  become NOT_AFFECTED (CODE_NOT_PRESENT), on agent projects only (`machines.agent_project`;
  elsewhere the property is the uploader's claim) and never carried or copied
  (`triage.sbom_claim`). Never fetch formulae per package: that would tell GitHub what the
  hosts run.
- Debian tracker verdicts (`vulnflow/debauto.py`, `debian-auto`, every `dt2dojo` round
  between `prune` and the triage rules, maintenance key): a package update is a new DT
  component, so the round marks `fixed` rows NOT_AFFECTED and carries a person's accepted
  `no-fix` risk (an EXPLOITABLE "Debian tracker:" ledger entry) to the new version only
  while package, release, urgency (not higher) and review date still hold. It never
  accepts a risk nobody accepted, with one exception (owner's decision 2027-01-01), only with
  `VULNFLOW_DEBIAN_ACCEPT=1`: P3/P4, not KEV, no fix, and Debian calls it minor (`is_minor`),
  without any analysis state and never reverted (`reverted`). The tracker is parsed only when a Debian component has a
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
- Post-quantum readiness (#226 step 1, `vulnflow/pqc.py`, `vulnflow pqc` and the weekly
  report's section; glue key, read-only): per active project, the oldest copy of OpenSSL,
  OpenSSH and Go's `stdlib` in its SBOM against `LIBRARIES` (the first release with a PQ
  hybrid key exchange by default, each with the release notes it was checked against).
  `report pqc` (`_pqc_report`, `vulnflow-report-pqc.timer`, monthly) mails it in full to
  `VULNFLOW_PQC_REPORT_TO`, the migration's owner, with the change since the last one
  (`report-state.json` key `pqc`). Versions come only from the SBOMs; never add a per-product or per-host lookup. A
  component counts by its package name or purl `upstream=`, and only for OS package or
  `generic` purls (`pkg:cargo/openssl` is a binding, not the library).
- Host crypto facts (#226 step 2; agent `add_crypto`, `pqc.host_crypto`, `vulnflow pqc` and
  `report pqc`'s "Host crypto facts"): with `crypto = true` (servers and clients) the
  agent adds the SSH client's settings for its user (`ssh -G` on a made-up host: nothing
  connects), the sshd's KexAlgorithms/HostKeyAlgorithms/Ciphers/MACs (`sshd -T` when it works
  as the agent's user, else sshd_config with its Includes outside Match blocks; "default"
  when unset, with the OpenSSH version), its host keys (the `.pub` files) and the first
  certificate of each .pem/.crt/.cer file under `cert_dirs` (`openssl x509 -text` on the
  certificate alone, from stdin) to the host SBOM as CycloneDX 1.6 `cryptographic-asset`
  components in the host project (not a separate `crypto:<host>` project: same ACL, same
  team). DT 5.2.2 drops `cryptoProperties`, so the facts are also `vulnflow:crypto:*`
  properties, and each asset's name and version are unique (fingerprint as version). Files
  named `*key*` aren't opened, a file with a private key in it is skipped whole. The server
  reads the properties only on `machines.agent_project` host projects and classifies:
  `pqc.ssh_offers_pq` (mlkem/sntrup in the list, or the OpenSSH default by version for
  "default" and the `+`/`-`/`^` forms), ML-DSA/SLH-DSA certificate keys as PQ, the rest
  classical. Inventory, never findings or alarms. With `tls_ports` (off by default, at most
  20) `tls_facts` makes one `openssl s_client -brief` handshake per port to 127.0.0.1 only,
  stdin empty, offering the three standard hybrids first (`TLS_OFFERS`: X25519MLKEM768,
  SecP256r1MLKEM768, SecP384r1MLKEM1024): the negotiated group says whether the listener
  does PQ (`pq` yes/no). A client that doesn't know them all offers X25519MLKEM768 alone, and
  one without that offers the classical groups, which makes the answer "unknown". Never in the root instance, never another address.
  Curves and algorithm families use CycloneDX 1.7's registry names (`cdx_curve`,
  `cdx_family`) in `vulnflow:crypto:curve`/`family`; the BOM stays 1.6 (DT validates it).
- Exposure and the shared view (#226 step 4; `pqc.weigh`, `pqc.attention_from_json`,
  `pqcfile.py`, the TUI's PQC tab, the start page's `/pqc`): hosts, code and devices get the
  exposure machines.toml (or the device list) gives them and sort by it as ranking does
  (`priority.EXPOSURE_COLUMNS`; unknown with internal), a classical key exchange first.
  `dt2dojo` writes `data/pqc.json` at most every 6 hours (`pqcfile.update`, same reads as
  `vulnflow pqc`, `--no-pqc-file` skips it), in place like `data/fixes.json`; the page and
  the TUI only read it, per team. `report pqc` keeps per-measure counts in
  `report-state.json` (`pqc.facts`) and shows the change since the last one.
- Crypto in code (#226 step 3; `deploy/forgejo/sbom.yml` with `CBOM=true`, `pqc.code_crypto`,
  `vulnflow pqc`, `report pqc`'s "Crypto in code"): cdxgen 13.12.0 (`-slim` binary, version
  and both sha256 pinned in the workflow, bumped by hand after the cooldown) with
  `--include-crypto --no-install-deps --no-include-formulation`, in a step without the DT key
  and with the job's tokens unset for cdxgen, secure mode unless root; a node
  script merges its `cryptographic-asset` components into syft's SBOM (version
  = OID and parameter set from the bom-ref, one per name and version, algorithms only
  (13.10's key entries named after source lines are dropped), `internal:*` properties
  dropped, values cut at 1000 characters). The server reads only component names from the lists `readiness`
  already fetched (no property call) and classifies them by name (`pqc.algorithm_class`:
  PQ first, then public-key algorithms Shor breaks, the rest "other"). A hint: JS/TS only in
  our tests of 13.12.0 (its Python and Go analysis needs atom, which the slim binary run
  didn't manage). `code_crypto` skips `host:` and `net:` projects.
- Crypto in dependencies (#226; `opencbom.py`, only with `VULNFLOW_OPENCBOM=1`): which language
  packages in the SBOMs have public-key crypto in their published source, from opencbom.com's
  nightly bulk files (CC BY 4.0; name the source where the data is shown). `load` downloads
  the files of the ecosystems in use whole, at most weekly, checks the manifest's sha256 and
  keeps `data/opencbom/<ecosystem>.json` (package -> scanned version -> algorithms that
  `pqc.algorithm_class` calls vulnerable or pq). `dependency_crypto` matches the component
  lists `readiness` read; a version that wasn't scanned gets the nearest one, and the row
  says which. One row per package and team: packages with nothing post-quantum first, then by
  exposure (`context.context_for`: a container's is its `images` entry's, never its host's)
  and number of projects. A changed row layout bumps `opencbom.FORMAT`: `pqcfile.update` then
  rewrites the file at once and the page skips an old one. A failed download keeps the old index and is shown as `problem`, never a failed
  round. In `vulnflow pqc`, `report pqc`, `data/pqc.json` and `/pqc`; not in the TUI, not in
  the hosts/code/devices list or its trends. dt2dojo and the host each keep their own copy.
- Device crypto (#226 step 5; the device list's optional `crypto` column, `config._device_crypto`,
  `devices.crypto_component`, `pqc.device_crypto`, `vulnflow pqc`, `report pqc`'s "Device
  crypto"): `<use>=<algorithm>` entered by hand, nothing scans or looks up a device. Uploaded
  as `cryptographic-asset` components (name = algorithm, version = use, unique for DT's
  merge) and part of the upload signature; the report reads the list itself, not DT.
