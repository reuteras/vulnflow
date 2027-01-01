# Daily usage

[Back to the README](../README.md). How findings and alerts reach you, what each team does
with them, how to clear false positives, and keeping the stacks up to date. Commands run on
the vulnflow server, in the repository directory.

## How findings and alerts reach you

Two paths run side by side, and the email reports summarise both.

**Watch: a CVE changes for a product you follow (OpenCVE).** OpenCVE's Airflow DAG imports CVE
changes regularly from its own knowledge base, NVD, the CVE List, Red Hat and CISA
Vulnrichment. When a change touches a vendor or
product in a team's subscriptions (from `inventory.toml` and `machines.toml`), OpenCVE adds
it to that team's project (`sysadm`, `users`, `dev`, `network`, … see [the teams](concepts.md#how-the-teams-work)). Each project has an alert automation
named `vulnflow`, created by `opencve-bootstrap`, which fires on every change and sends a
webhook: an HTTP POST with the CVE, its CVSS score and the event types, from OpenCVE's
worker to `http://vulnflow-receiver:8380/opencve` on the Docker network the two share, with
the shared secret `VULNFLOW_WEBHOOK_TOKEN` in an `X-Vulnflow-Token` header. Nothing leaves
the server. The receiver then:

1. looks the CVE up in CISA KEV, FIRST EPSS and CIRCL sightings, and ranks it P1 to P4
   ([Priority tiers](concepts.md#priority-tiers));
2. decides whether the change is worth a message ([Which changes notify](concepts.md#which-changes-notify)):
   the CVE is new to the project, was just added to KEV, became more serious, or is one
   somebody follows in OpenCVE. A title, description or reference edit on an old CVE is
   not;
3. appends every change to `alerts.jsonl` in its data volume (for the SIEM and the
   reports), with `notify` saying why it notified (empty: logged only);
4. for P1 and P2 changes that notify: posts a message mentioning the team to chat (`VULNFLOW_CHAT_WEBHOOK`:
   your own Mattermost, Slack or Teams webhook, or vulnflow's local Mattermost from
   `./vulnflow.sh chat-up`, channel `alerts`), and sets the CVE's status in the OpenCVE project to `to_evaluate` if nobody has set one;
5. for P1 (`VULNFLOW_SOC_MIN_TIER`) changes that notify, whatever the team and also when no team owns the
   project: posts it to the SOC channel (`VULNFLOW_SOC_WEBHOOK`; the local Mattermost's
   `soc` channel), naming the team instead of mentioning it.
   The two deliveries are independent: one failing doesn't stop the other.
   Noisy products are the exception for step 4's channel: CVEs matching a `[chat.<name>]` in
   `machines.toml` (its `match` against the subscription that made OpenCVE notify) go to
   that channel (`VULNFLOW_CHAT_WEBHOOK_<NAME>`) instead, from `min_tier` up (default P2).
   The channel is shared by all teams: OpenCVE sends each team's project its own webhook,
   and the receiver posts a CVE change once (remembered for 24 h in
   `data/alerts.channels-seen.json`), naming every team whose subscriptions cover it.
   Without the webhook set, they stay in the team channel. A team subscribed to a whole
   vendor never matches a `vendor:product` channel; `serve` and `chat-up` warn about it.

**Match: a CVE is found in something you run (Dependency-Track).** The push agents (daily)
and CI (per release) upload SBOMs; Dependency-Track matches every component against NVD,
OSV and the GitHub advisories, also when a new CVE arrives later for an SBOM it already has.
Every 30 minutes `dt2dojo` copies the open findings into DefectDojo, one product per DT
project under the team's product type, and closes the ones that are gone.

**New in KEV: the catalog itself.** OpenCVE only reports a KEV addition for a product a team
follows, and only when its knowledge base records it (up to a day and a half later). So
every `dt2dojo` round (every 30 minutes) also runs `kev-watch`: it compares the KEV catalog
(CISA's, plus VulnCheck KEV when `VULNCHECK_API_TOKEN` is set, see below) with the entries it has seen (`kev-seen.json` in the data directory) and, for each new one,
looks for open Dependency-Track findings with that CVE and for teams whose OpenCVE
subscriptions name the vendor. Entries that hit something go to chat
(`VULNFLOW_CHAT_WEBHOOK`), mentioning those teams:

```text
@dev @network New in KEV (2):
- CVE-2026-0010 OpenSSL OpenSSL: OpenSSL bug (CISA KEV, added 2026-11-25)
  open finding, team dev: code:web@2: openssl 3.0.1; container:app@1.0: openssl 3.0.1
- CVE-2026-0011 Citrix NetScaler: NetScaler bug (VulnCheck KEV, added 2026-11-25, ransomware use)
  vendor followed by: network
```

Every new entry, also those that match nothing of ours, goes to the SOC channel
(`VULNFLOW_SOC_WEBHOOK`) when it is set. The first run only records the catalog. An entry
counts as seen once its messages were delivered, so a chat outage is retried.
`python3 -m vulnflow kev-watch --dry-run` shows what is new without posting;
`dt2dojo --no-kev-watch` turns it off. The vendor match is by name only (KEV's "Palo Alto
Networks" against NVD's `paloaltonetworks`), not by product or version.

**A channel per catalog.** To follow a catalog without reading the SOC channel, give it a
channel of its own: `VULNFLOW_KEV_WEBHOOK_CISA` and, with a VulnCheck token,
`VULNFLOW_KEV_WEBHOOK_VULNCHECK`. `./vulnflow.sh chat-up` creates the local Mattermost's
`kev-cisa` and `kev-vulncheck` channels and sets both; with another chat, create the channels
and set the webhook URLs yourself. Each channel gets every new entry in its catalog, as that
catalog lists it (name, date), with the same matches as the SOC message, in one message per
round listing every entry, those that hit something first. A message longer than 15,000
characters (Mattermost refuses posts over 16,383 by default) goes out as numbered parts,
"New in VulnCheck KEV (120), part 1/2:", split between entries. VulnCheck
adds about 13 entries a day, and up to about 100 on a busy day (measured over the 60 days to
2026-11-29); CISA about one. Each channel keeps its own record in `kev-seen.json`: CISA adding
a CVE that VulnCheck listed weeks earlier is posted in `kev-cisa` (the team and SOC channels
had it once already). The first run of a channel only records, and a failed post is retried
for that channel alone. Removing the VulnCheck token stops posts to `kev-vulncheck`; the
channel stays.

**VulnCheck KEV (optional).** With a free community token from VulnCheck in `.env` as
`VULNCHECK_API_TOKEN`, vulnflow adds VulnCheck's Known Exploited Vulnerabilities catalog to
CISA's: in November 2026 it listed 6164 CVEs against CISA's roughly 1800, often because of
an exploitation report or a public exploit before CISA lists them. Its CVEs count exactly
like CISA's: the KEV row of the tier matrix (P1/P2, so also paging), `known_exploited` in
DefectDojo, the reports and newsletters, and `[triage.*]` rules skip them unless
`allow_kev`. Expect more P1/P2 findings once it is on. Every place that names the catalog
says "CISA KEV" or "VulnCheck KEV" (CISA when both list it), as VulnCheck's licence asks
for attribution. The whole index is downloaded every 6 hours into
`data/vulncheck-kev.json` (5 requests); if VulnCheck is down the last copy is used, and
without one CISA's catalog alone. The first `kev-watch` run with a token only records
VulnCheck's entries, as the very first run does for CISA's, so chat doesn't get thousands of
messages. A CVE is posted once, whichever catalog lists it first.

When OpenCVE does report the addition (its event `metrics` with `added.kev`), the receiver
counts the CVE as KEV even if its own copy of the catalog, cached for 6 hours, doesn't have
it yet, so the alert is P1.

**New P1/P2 findings: chat and paging.** The same round tells the team channel about new
P1/P2 findings, the SOC channel about new P1 findings, and pages (`VULNFLOW_PAGE_WEBHOOK`)
for new P1 findings on a `critical` asset, once per finding and channel. Findings on a
noisy product (`[chat.<name>]` in `machines.toml`, matched on the component's CPE) go to
that channel instead of the team's, like the OpenCVE alerts. See
[Step 4 in use](exposure.md#step-4-in-use).

**Email reports** (daily when something needs action, weekly always): new P1/P2 alerts,
new critical/high/KEV findings, hosts that stopped uploading, and versions to deploy. See
[Email reports](#email-reports).

## Where to look

| Question | Where |
| --- | --- |
| Which CVEs changed for the products my team follows? | OpenCVE, the team's project; `to_evaluate` = P1/P2 nobody has looked at yet |
| Which of our hosts, images and apps have a vulnerable component? | Dependency-Track, projects tagged `team-<team>`: `host:…`, `container:…`, `code:…`, apps from CI |
| What are we working on, who owns it, by when? | DefectDojo, the team's product type (Sysadmin, Network, Workplace, …); filter by the `tier-p1`/`tier-p2` tags and sort by planned remediation date ([Step 3](exposure.md#step-3-in-use)), or by the `host-*` / `kind-*` / `group-*` tags |
| Which hosts stopped uploading? | `python3 -m vulnflow machines`, or the email report |
| Which hosts run an old agent? | `python3 -m vulnflow machines`: `agent outdated` or `agent unknown` |
| Which vulnflow does the server run? | The first line of `./vulnflow.sh status` |
| Does a team have no SBOM at all yet? | `python3 -m vulnflow sync --dry-run` |
| How serious is CVE-X right now? | `python3 -m vulnflow enrich CVE-X` ([Look up a CVE](#look-up-a-cve)) |
| Where on disk is component X? | `python3 -m vulnflow where <name> [--version V]` |
| What do I change to close the most findings? | `python3 -m vulnflow fixes [--team T] [--top N] [--paths] [--json] [--osv]`, or tab 5 in the TUI ([What to fix first](#what-to-fix-first)) |
| Which hosts and images can't do a post-quantum key exchange yet? | `python3 -m vulnflow pqc [--team T] [--all] [--json]`, or the weekly report: per project, the oldest OpenSSL, OpenSSH and Go (`stdlib` in binaries) in its SBOM, against the first release with a post-quantum hybrid key exchange by default (#226). What a host *can* do, not how it is configured. For how it *is* configured, set `crypto = true` (and `cert_dirs`, and `tls_ports` for TLS listeners on 127.0.0.1) on a server or laptop in `machines.toml`: the same command then lists per host whether its sshd, its SSH client (`ssh -G`) and its TLS listeners offer a PQ hybrid key exchange, its host keys and its certificates' public keys and expiry, for repositories with `CBOM=true` in their SBOM workflow the algorithms their code calls (cdxgen, JS/TS only), with `VULNFLOW_OPENCBOM=1` the dependencies whose published source has public-key crypto (opencbom.com's open data, matched locally; a hint, not that your code uses it), and for network devices the `crypto` column of `devices.csv` (by hand). Most exposed first (machines.toml's `exposure`). The same list is on the start page (`/pqc`) and in the TUI's PQC tab, from `data/pqc.json` that dt2dojo writes every 6 hours |
| Where do most findings come from? | `python3 -m vulnflow stats [--team T] [--top N] [--json]`: per project kind, project, component, ecosystem and advisory source; findings DT knows are aliases count once |
| Why is one vulnerability listed twice (GHSA and PYSEC)? | It isn't any more: each `dt2dojo` round keeps one finding per alias group open and suppresses the rest with a "Duplicate of …" comment (`python3 -m vulnflow duplicates` shows what it would do). A decision on one id of a group (Not Affected, False Positive, an accepted risk) is copied to the others. Unsuppress a duplicate, or triage any finding of the group, and vulnflow leaves that group to you |
| How do I close a finding for good, everywhere it shows up? | A `[triage.<name>]` rule in `machines.toml` (see `machines.example.toml`): every `dt2dojo` round applies it to matching open findings, with your reason and a review date; `python3 -m vulnflow triage-rules` shows what it would do. The daily report lists what rules closed and which rules are past their review date |

Dependency-Track analyses new SBOMs within minutes; DefectDojo follows at the next
`dt2dojo` round (`python3 -m vulnflow dt2dojo` runs one now).

## In the terminal: `./vulnflow.sh tui`

The same data without a browser, on the server (over ssh):

| Key | Does |
| --- | --- |
| `1`-`6` | tabs: Findings, Alerts (the receiver's log, newest first), Hosts (last SBOM upload), Updates (`check-updates`), Fixes (`vulnflow fixes` for the findings loaded), PQC (the post-quantum inventory from `data/pqc.json`, most exposed first) |
| `j`/`k`, arrows, PgUp/PgDn | move |
| `/`, `t`, `s`, `p` | filter findings by text (CVE, component, project), team, minimum severity, tier (opens on P1-P2; `p` steps to P1-P3, all, P1; threat and asset context, [Step 2](exposure.md#step-2-in-use)) |
| Enter | the finding: project, component, purl, description, KEV, where on disk |
| `/`, `t`, `p`, `e` (Alerts) | filter alerts by text (CVE, title, project, description), team, tier (P1, P1-P2, P1-P3, all), KEV only |
| `n` (Alerts) | show all logged changes, not only those that notified ([Which changes notify](concepts.md#which-changes-notify)); each line says why: `new`, `kev`, `worse`, `fol` (followed) or `log` (logged only) |
| Enter (Alerts) | the alert: title, tier and reasons, why it notified, products it matched, team and OpenCVE project, events, CVSS, EPSS, KEV, sightings, description, OpenCVE link (`OPENCVE_URL`) |
| `J`/`K` (in a finding or alert) | the next/previous one in the list |
| `J`/`K` (in the finding) | the next / previous finding in the current list; the list cursor follows |
| `m` (in the finding) | mark it right there, after reading it; once written the next finding in the list is shown |
| space | select several findings |
| `m` | mark the selected (or current) findings: Not Affected with a justification, False Positive, or an accepted risk with a review date; asks for a reason and a `y` first |
| `g` | group the findings by component version (one line each: worst tier, KEV, findings, vulnerabilities, hosts/images); Enter opens a group as a list, `g` goes back, `m` on a group marks all of it |
| `R` | a `[triage.*]` rule for the current group (or the selected findings) to paste into the start page's triage form: component, version, vulnerabilities and projects filled in |
| `r`, `q` | reload, quit |

A finding's details have a **Fix** line: for a Debian package the Debian tracker's verdict
for the installed release (update to which version, none needed because Debian already fixed
it, or none yet with the urgency and Debian's note, e.g. "fix queued for the next point
release"), from the tracker file in `data/` (its age is shown when older than two days;
downloaded only when there is none); for anything else the fixed versions Dependency-Track
has from GitHub or OSV, with the one for the installed branch. NVD records carry none, so
"unknown" there means unknown, not "no fix"; `patches --osv` can ask OSV.

Marking writes the same Dependency-Track analysis as `ignore` (and to the same ledger, so
`unignore` takes it back), so it needs `DT_ADMIN_PASSWORD` in `.env`; without it the TUI is
read-only. A finding somebody else already triaged is left alone and stays in the list.

There is one ledger, `data/ignored.jsonl` on the host: `ignore`, the TUI and `unignore` write
it from the shell, and the `dt2dojo` container appends its `[triage.*]` decisions to the same
file (a bind mount; `./vulnflow.sh` creates it group-writable). So `unignore` can take back a
rule's decision too, and the daily report sees what the rules closed.

## On a phone: the start page's triage view

`https://<VULNFLOW_TS_HOST>/triage` (log in with Tailscale; the Tailscale app on the phone
puts it on the tailnet) lists the open findings of the teams you have a role for, most
urgent first (tier, KEV, severity), with a search box and team and tier filters. Tap a
finding for its details, links to Dependency-Track, OpenCVE and DefectDojo, and, with a
triager or admin role for its team (`[access.<team>]` `triager`/`admin`, or
`[access.admin]`), a decision form: Not affected (with a justification), False positive,
or an accepted risk (Will Not Fix / Can Not Fix, with a review date). A reason is required.
The same CVE on the same component version elsewhere is offered as one checkbox per kind of
place ("Other hosts", "Other containers", "Other code projects", "Other network devices"),
each naming the places, so one decision can cover, say, every container but not the hosts.

The page never writes to Dependency-Track (its key is read-only). It queues the decision in
`data/triage-requests.jsonl`, and the next `dt2dojo` round (every 30 minutes) checks it
again and writes it with the maintenance key, exactly as the TUI would: same ledger (so
`unignore` takes it back), a finding somebody triaged in the meantime is left alone, and
the comment names who decided (`…; decided by <login>; reviewed … via vulnflow
web`). A request not applied within 7 days is dropped. "Queued decisions" shows each one
as queued, written, already, kept, refused (with the reason) or expired.
The header of every start page shows how many decisions in your teams are still waiting
("2 queued"), linking to that list. The list itself can hide the findings with a decision
waiting ("hide N queued"); the choice is kept until you log out.

The list is cached for ten minutes ("reload" fetches it again, at most once a minute), so
a finding decided elsewhere can show for a while. finding-watch's chat lines link to the
view, filtered to the vulnerability, when `VULNFLOW_WEB_URL` is set.

### Findings held back

Some findings can't affect us, and `dt2dojo` doesn't forward them (#225). Today that means
findings Debian's security tracker rates `unimportant` for the release and source
package, and clients' findings that are neither KEV nor P1. A package that no sample of
the container saw loaded ([the agent's sampler](sboms.md)) is not a reason: samples every
2 hours miss a library that loads only while a program runs now and then, on a lazy
import or through dlopen, so those findings are forwarded and the sampler's data is advice
for slimming the image (below). Debian's `end-of-life` (no
security support for the package) is shown: update or replace the package, or accept the
risk with `ignore`. Dependency-Track
still has them all: nothing is suppressed or written there, and every round checks again,
so a finding comes back by itself when the facts change. A finding in a KEV catalog is
always forwarded.

A held-back finding that was open in DefectDojo is closed by the next re-import, tagged
`vulnflow-held-back` and `held-back-<reason>` (e.g. `held-back-debian-unimportant`) so it
doesn't look fixed. The tags come off when it is forwarded again. The reports count held-back
findings by reason. `priorities --all` and the TUI's `c` show them. The last round's list is
in `data/held-back.json`.

The daily report's **Slimming** section gives the SOC counts of images judged, packages
never observed loaded, and findings on those packages. It also counts images still sampling
and images the sampler couldn't judge (for example, because a healthcheck runs another
program or the containers use rootless Podman).

Image owners can review their candidates under "remove from image": `python3 -m vulnflow fixes`
ends with a **Slim an image** block (per image, the packages with findings first, with
their package URLs, then the never-loaded packages without findings; `--team` narrows
it, `--json` has it as `slimming`), and the start page's `/fixes` shows it for your
teams' images with a link to the image's Dependency-Track project.

### Fixes on the start page

`https://<VULNFLOW_TS_HOST>/fixes` shows [what to fix first](#what-to-fix-first) for your
teams: the fixes that close a P1/P2 or KEV finding, the P1/P2 or KEV findings no fix
closes, the lower-priority fixes (up to 50; `python3 -m vulnflow fixes` lists all) and how
many findings wait for somebody else, and the [images to slim](#findings-held-back). A fix
shared with another team shows only your team's places and findings. The list is what the last `dt2dojo` round wrote to
`data/fixes.json` ("as of …"), so it is at most 30 minutes old; older than two hours, the
page asks whether `dt2dojo` is running. Clients' findings that are neither KEV nor P1 and
[held-back findings](#findings-held-back) are left out, as in the reports. `dt2dojo --no-fixes-file` skips writing it.

Each fix links to where the component is made, to check for a newer release: the Debian
package tracker, the Go module's repository and pkg.go.dev, the PyPI/npm/crates.io/
RubyGems/Maven/Homebrew page, and for a container image its own source and homepage labels
(`org.opencontainers.image.source` / `.url`, kept by the agent) and its Docker Hub or Quay
page. "Our tools" opens each vulnerability in the triage list, Dependency-Track, OpenCVE,
DefectDojo and its public record (osv.dev or Debian's security tracker), and each place in
Dependency-Track. The links are built from what vulnflow already has, without asking any
of those sites; the page sends no referrer, so a site you open learns only what you open.
An image scanned by an older agent has no labels yet: it gets them with its next upload.

## Tab completion

`./vulnflow.sh completion` prints a completion script for bash and zsh (zsh through its
`bashcompinit`). It is generated from `vulnflow.sh` and the Python CLI each time, so it
can't fall behind. It completes `vulnflow.sh`'s commands and their fixed arguments
(`report daily|weekly`, `upgrade dojo|opencve|dtrack`, …), and the Python CLI's
subcommands, options and choices, with host names from `machines.toml` for `agent-bundle`
and `agent-revoke`. For the Python CLI, use a shell function named `vulnflow`; an alias
doesn't work in zsh, which expands aliases before completing, so it would complete
`python3` instead.

Let the function call `./vulnflow.sh cli`, not `python3 -m vulnflow` directly: `cli` loads
`.env` and sets `VULNFLOW_CHAT_HOOK_BASE` to Mattermost's port on 127.0.0.1. The webhook
URLs in `.env` name `mattermost`, which resolves only on the Docker network, so a bare
`python3 -m vulnflow dt2dojo` on the host fails every chat post with "Name or service not
known".

```sh
# ~/.zshrc or ~/.bashrc (path to your clone)
source <(~/vulnflow/vulnflow.sh completion)
vulnflow() { ~/vulnflow/vulnflow.sh cli "$@"; }
```

Rerun the `source` line (or open a new shell) after pulling a version with new commands.

## Sysadmin: common tasks

### A P1/P2 alert arrives

1. Open the CVE in OpenCVE (team project `sysadm`). It is `to_evaluate`.
2. Does it affect us? `python3 -m vulnflow where <component>` and Dependency-Track's
   component search show where it is installed; for a product without an SBOM (firewall,
   switch, SaaS) you know from your own inventory.
3. Set the OpenCVE status (`analysis_in_progress`, `remediation_in_progress`,
   `not_applicable`, `risk_accepted`, `resolved`, …) and an assignee. The receiver only
   sets `to_evaluate` on a CVE that has no status, so yours stays.
4. If it is installed somewhere it shows up as a DefectDojo finding too; do the work there.

### A new finding on a Debian package

Most Debian findings are already fixed by a Debian backport (NVD only knows upstream
versions). Check before you patch:

```bash
python3 -m vulnflow debian --team sysadm --action fixed   # fixed in the installed version
python3 -m vulnflow debian --team sysadm --action update  # an apt upgrade fixes it
python3 -m vulnflow debian --team sysadm --action no-fix  # no fix in this release yet
```

`fixed` rows are false positives: clear them ([Fixed by a Debian
backport](#1-fixed-by-a-debian-backport)). `update` rows are real: `apt upgrade` on the host,
and the next agent run closes them. `no-fix` rows wait for Debian; accept the risk with a
review date if the urgency is low ([Accepted risks](#4-accepted-risks)).

Every `dt2dojo` round does part of this by itself (`python3 -m vulnflow debian-auto` shows
what it would do). A package update is a new component in Dependency-Track, so its findings
open again; the round marks the `fixed` rows Not Affected (`CODE_NOT_PRESENT`), and carries an
accepted `no-fix` risk to the new version of the package while Debian still has no fix, the
source package and release are the same, the urgency hasn't gone up and the review date
hasn't passed (it keeps that date). A `no-fix` row nobody accepted stays open for you.

With `VULNFLOW_DEBIAN_ACCEPT=1` in `.env` the round also accepts, for 90 days, the `no-fix` rows
Debian itself calls minor: urgency `unimportant`, or "no DSA" (minor, postponed or ignored).
It leaves out P1/P2 and KEV findings, what Debian hasn't assessed, anything with a decision
(also one shown again after its review date) and anything you took back with `unignore`. The
daily report says how many were accepted. `python3 -m vulnflow debian-auto --accept-minor` shows
what it would do.

### A host stopped uploading

The report or `python3 -m vulnflow machines` says `STALE` or `never pushed`. On the host:

```bash
systemctl status vulnflow-agent.timer vulnflow-agent.service   # Linux
journalctl -u vulnflow-agent.service -n 50
tail -50 ~/Library/Logs/vulnflow-agent.log                       # macOS
```

Usual causes: the host was off, syft is missing or failed (out of memory or `/tmp` space on
a large image), or the key was revoked (`agent-bundle` makes a new one). See
[What to expect](sboms.md#what-to-expect).

### After upgrading a host or an image

Nothing to do. The next agent run uploads the new versions; Not Affected and False Positive
decisions carry over to the new image tag, and the old tag is retired (its findings closed
in DefectDojo) at the first `dt2dojo` round after that run. `python3 -m vulnflow prune`
shows what the next round will do.

### Laptops and desktops: patch compliance

On a client (a host with `client = true` in `machines.toml`, the default for
`kind = "macos"`) the question is whether macOS and the apps are up to date, not which CVE
each old version has. The weekly report's **Clients** section lists, per client:

- macOS against the newest release of the same major line in Apple's list of current
  versions (`behind (27.2.1)`; a line Apple no longer lists is `unsupported line`);
- how many Homebrew packages are out of date, and which (from the agent's
  `vulnflow-client-status` component: `brew info --installed`'s `outdated` flags against the
  laptop's own Homebrew index, nothing fetched per package);
- when it last uploaded.

Its findings stay in Dependency-Track, `where`, `kev-watch` and `finding-watch`, but
DefectDojo, `priorities`, the TUI and the reports' Needs action and new findings show only
the KEV and P1 ones. `priorities --all` lists the rest; in the TUI `c` shows them.
Apple's list is fetched by the server at most once a day; if Apple can't be reached the
last copy is used, and the report says when it is two days old or more.

### A product without an SBOM

Appliances, firmware and SaaS are followed only in OpenCVE: add the vendor or product to the
team's subscriptions (`[subscriptions.sysadm]` in `machines.toml`), then
`python3 -m vulnflow sync`. `suggest-subscriptions` proposes products from what
Dependency-Track has seen.

## Developer: common tasks

### An SBOM per release

Run [`scripts/ci-sbom-upload.sh`](../scripts/ci-sbom-upload.sh) in the release pipeline
(see [SBOM of an app](sboms.md#sbom-of-an-app)); for a Forgejo repository, copy the example
workflow ([From Forgejo Actions](sboms.md#from-forgejo-actions)). Each release becomes its own project version
in Dependency-Track and its own test in DefectDojo; `prune` retires a version two days after
a newer one is uploaded and the old one no longer is.

### What to fix first

```bash
python3 -m vulnflow fixes                            # what to change, and how many findings each change closes
python3 -m vulnflow priorities                       # P1 and P2 findings, every team, with reasons
python3 -m vulnflow priorities --all                 # every tier, P1-P4
python3 -m vulnflow priorities --team sysadm --json  # one team, for scripts
```

Every view opens on what needs action: a fix that closes a P1/P2 or KEV finding, and a
P1/P2 or KEV finding no fix closes (mitigate it, or accept the risk with a review date).
That is the daily report's first section, what `priorities` lists without `--all`, and
what the TUI's Findings tab shows until `p` widens it; `fixes` heads the two parts. The
rest is the long tail: counted, and in the weekly report followed as patch speed
([Email reports](#email-reports)). P1/P2 findings that wait for a Debian fix are counted,
not listed, unless they are in KEV: there is nothing to do until the fix lands, and then
they come back as a package fix.

The tier combines the threat (KEV, EPSS, CVSS) with the project's exposure and criticality
from `machines.toml` ([Exposure and criticality](exposure.md#step-2-in-use)).

The open findings grow with the number of machines; the work grows with the number of
distinct changes. `fixes` groups the open findings into those changes, KEV first, then by
tier, then by how many findings each closes:

| Kind | One line per | Change |
| --- | --- | --- |
| package | Debian package, release and fixed version, across hosts | update the package (Debian tracker, as `vulnflow debian`) |
| image | container image | update or rebuild the image; its fixes are listed under it, Debian packages included (nothing is patched inside an image) |
| dependency | component version and fix, across hosts (a Go module in a binary, a Python package) | update whatever carries it; `--paths` shows the files, like `where` |

What has no change to make is only counted: Debian has no fix yet, Debian says already
fixed (`debian-auto` closes those every round), no fixed version recorded (NVD never has
one), Debian findings the tracker can't classify, and Go modules built from a commit
(a pseudo-version sorts before every release, so every advisory matches; check the commit
date instead). Each change goes to the highest fixed version its findings need, so one
line closes every advisory on that component version. Fixed versions come from
Dependency-Track's record of each vulnerability (GitHub, OSV); `--osv` also asks osv.dev
for the ones DT has none for, which sends those package URLs to osv.dev. The reports'
"Needs action" lists the P1/P2 and KEV fixes; the weekly report also lists the first 15 of
all fixes.

A dependency bundled in a binary (go-jose inside `/usr/bin/containerd`) is fixed when the
package that carries the binary ships a release with the fix. The agent finds that package
(dpkg's file lists, or the Homebrew Cellar path) and asks the host's own package index
whether a newer version exists (`apt-cache policy`, Homebrew's `outdated`; nothing is
fetched). If every host's carrier is current, the fix is not an action but counted as
"bundled in a package with no newer release yet", and the weekly's patch speed shows it as
waiting for upstream; P1/P2 and KEV findings among them are still listed as having no fix,
so a mitigation or an accepted risk is decided. If a carrier has a newer version, the fix
says which update to install ("update containerd.io 2.4.2-4 -> 2.4.3-1 (may contain the
fix)"): whether that release contains the fixed module isn't known without asking upstream
per product, which vulnflow doesn't. A binary no package owns, or a package index older
than 7 days, changes nothing. Container images are not covered: nothing local says whether
a newer tag exists.

### A finding in a dependency

```bash
python3 -m vulnflow patches --team dev          # which findings have a fixed release (DT's data)
python3 -m vulnflow patches --team dev --osv    # also ask osv.dev (sends package URLs out)
python3 -m vulnflow where requests --version 2.31.0   # which images or apps carry it
```

`patches` gives the fix for the installed branch (`recommended`). Bump the dependency, and
the next release's SBOM closes the finding. With Renovate or Dependabot in the repository,
the weekly `patches --osv` is the list of what their next merges will fix.

### The vulnerable code is never reached

If the vulnerable function is not used (a CLI-only feature of a library, a platform you do
not run), record it as Not Affected with the justification `CODE_NOT_REACHABLE`; see
[Investigated by hand](#3-investigated-by-hand). It carries over to the next release as long
as the component and the CVE stay the same.

For Go binaries this can be automatic: on a host with `govulncheck` set in `machines.toml`,
the agent checks each Go binary, and with `VULNFLOW_GO_REACH=1` every `dt2dojo` round closes
the findings whose vulnerable package isn't in the binary (`CODE_NOT_PRESENT`) or whose
vulnerable functions it can't reach (`CODE_NOT_REACHABLE`), and opens them again if a later
scan finds them reachable. `python3 -m vulnflow go-reach` shows what it would do; see
[Go reachability](reachability.md).

### Accepting a risk for now

Affected, no fix yet, and you decide to live with it until a date: [Accepted
risks](#4-accepted-risks). It comes back by itself after the review date.

## False positives and known-OK findings

| Case | How you recognise it | What to do |
| --- | --- | --- |
| Fixed by a Debian backport | `debian --action fixed` lists it | [1](#1-fixed-by-a-debian-backport): `ignore`, Not Affected, `CODE_NOT_PRESENT` |
| Disputed or rejected CVE | `disputed` lists it with a reason | [2](#2-disputed-rejected-or-every-version-in-nvd): `ignore`, False Positive |
| NVD lists every version (`ANY-VERSION`) | `disputed` lists it; an old CVE on a current version | [2](#2-disputed-rejected-or-every-version-in-nvd), after checking it is really fixed |
| Wrong product matched | CVE is about another project with the same name (e.g. CVE-2014-125070 on the Rust crate `console`) | [3](#3-investigated-by-hand): False Positive with the reason |
| Version range misread | NVD's range excludes the installed version, but DT matched (e.g. a `3.0.0b9` bound) | [3](#3-investigated-by-hand): False Positive with the reason |
| Version unknown (`UNKNOWN`, Go pseudo-version) | every historic CVE of the package matches | fix the SBOM, not the finding: see [What to expect](sboms.md#what-to-expect); these findings close when the version is right |
| Code not present or never reached | you checked the code or the build | [3](#3-investigated-by-hand): Not Affected, `CODE_NOT_PRESENT` / `CODE_NOT_REACHABLE` |
| Ubuntu or Red Hat package already patched | `vendor --ubuntu` / `--redhat` says `fixed` | [1](#1-fixed-by-a-debian-backport), with the `vendor --json` file |
| Affected, but accepted for now | your decision | [4](#4-accepted-risks): Exploitable + Will Not Fix / Can Not Fix with `--review-by` |

Record every such decision in **Dependency-Track**, not in DefectDojo: `prune` carries it to
later versions of the same build and DefectDojo closes the finding at the next round. A
decision made only in DefectDojo stays with that one version.

`ignore` reads a review file (the JSON from `debian --json`, `disputed --json` or
`vendor --json`, edited down to the rows you agree with) and writes one analysis per row.
It needs `DT_ADMIN_PASSWORD` (in `.env` on the server). It skips findings that are already
marked, so rerunning a step only adds what is new; it applies every row in the file, so
read the file first; `unignore` takes any of it back. Without `--apply` it is a dry run.

For a decision no review file covers, select the open findings directly, the way a
`[triage.*]` rule matches them (component name case-insensitive, vulnerability ids with their
aliases, optional versions, project globs and teams), with the reason as the comment:

```bash
python3 -m vulnflow ignore --component openssl --project 'host:web*' \
    --vuln DEBIAN-CVE-2026-1,DEBIAN-CVE-2026-2 --reason "QUIC and CMS only; no Debian fix yet" \
    --state EXPLOITABLE --response CAN_NOT_FIX --review-by 2027-01-31          # dry run, then --apply
python3 -m vulnflow unignore --component openssl --project 'host:web*'       # only those ledger entries
```

A one-off decision belongs here; one that should hold for every later version or host is a
`[triage.*]` rule (start page).

### 1. Fixed by a Debian backport

NVD compares upstream version numbers, and Debian fixes in its own package versions, so a
package with the fix backported still matches NVD's range:

```bash
python3 -m vulnflow debian --action fixed --json > fixed.json     # read it, drop rows you disagree with
python3 -m vulnflow ignore --from fixed.json --justification CODE_NOT_PRESENT            # dry run
python3 -m vulnflow ignore --from fixed.json --justification CODE_NOT_PRESENT --apply
```

Each analysis says which Debian version fixed it and which is installed. Ubuntu and Red Hat
packages work the same way with `vendor --ubuntu --action fixed --json` or
`vendor --redhat …` (they send the CVE ids to ubuntu.com or access.redhat.com).

### 2. Disputed, rejected, or "every version" in NVD

The supplier says it is not a vulnerability, the CVE was withdrawn, or (`ANY-VERSION`) NVD's
record lists the product with version `*` and no version range, so every version ever made
matches: an old CVE (more than 2 years, `--any-version-years`) on a current version is NVD's
data error. Seen: 72 Safari CVEs from 2005-2012 matching Safari 27.2 on every Mac, 144
findings on two laptops. Check each reason (the `NOTE:` text, or product and dates) before
agreeing.

`ANY-VERSION` is a list to review, not a verdict: an old CVE nobody ever fixed is real too
(2026-11-24: `rsa` 0.9.x and CVE-2023-49092, the Marvin attack, which RustCrypto has not
fixed). Delete those rows from the file before `ignore`. Safari's version changes with every
macOS update, so these come back as new findings on the new version; rerunning this step
marks them again:

```bash
python3 -m vulnflow disputed --json > disputed.json
python3 -m vulnflow ignore --from disputed.json --state FALSE_POSITIVE            # dry run, then --apply
```

Some of these records also name the operating system: CVE-2007-6166 (a QuickTime bug, in
VulnCheck KEV) lists every Safari version, but only on Mac OS X 10.3.9-10.5.8.
Dependency-Track ignores that condition. On a Mac whose macOS is newer than every version
listed, vulnflow ranks such a finding P4 with the reason `check: NVD data error: …`, even when
it is in KEV, and leaves it out of the KEV and needs-action lists. It isn't suppressed:
`priorities --all` and `disputed` list it. This uses the NVD data `disputed` keeps in
`data/nvd/`, so run `python3 -m vulnflow disputed` once after upgrading, and now and then
after that; without it the finding keeps its normal tier.

`UNMAPPED-GO`: a Go advisory the Go vulnerability database couldn't map to the product's
releases. Its report says so ("could not be automatically mapped to standard Go module
versions"), and its ranges are left open, so every version matches. This happens for products
whose releases aren't Go module versions, such as Grafana (2026-12-02: 41 findings on
Grafana 13.3.2, four of them P2 on old CVEs' EPSS, all false). vulnflow checks the installed
version against the aliased GitHub advisory's ranges, which Dependency-Track mirrors and which
carry the real release numbers. Inside a range, nothing changes. Outside all of them, or with
no GitHub ranges to check, the finding is listed here and ranked P4 at most, with the reason
(so it isn't posted to chat and doesn't make the report). A version that can't be compared
counts as affected, and a KEV entry is never lowered. Close them the same way, after a look
at the GitHub advisory.

### 3. Investigated by hand

A wrong product, a misread version range, code that is not in the build or never reached:
nothing generates these, you found them.

- **One or two findings:** in Dependency-Track's UI, open the project, Audit
  Vulnerabilities, the finding, and set the Analysis (state, justification, a comment saying
  why) and Suppress. `prune` carries it to later versions like any other decision.
- **Many:** take the rows for those findings from a `debian`, `disputed` or `vendor`
  `--json` file (they carry the UUIDs `ignore` needs), set `reason` on each, and run
  `ignore` with the matching state and justification:

```bash
python3 -m vulnflow ignore --from wrong-product.json --state FALSE_POSITIVE   # dry run, then --apply
python3 -m vulnflow ignore --from unused.json --justification CODE_NOT_REACHABLE
```

Justifications: `CODE_NOT_PRESENT` (the fix is in, or the vulnerable part is not compiled
in), `CODE_NOT_REACHABLE` (the code is there but never runs with outside input),
`REQUIRES_CONFIGURATION`, `REQUIRES_DEPENDENCY`, `REQUIRES_ENVIRONMENT`,
`PROTECTED_BY_COMPILER`, `PROTECTED_AT_RUNTIME`, `PROTECTED_AT_PERIMETER`,
`PROTECTED_BY_MITIGATING_CONTROL`. Examples seen on this estate (2026-11-24): CVE-2014-125070
on the Rust crate `console` (another project), CVE-2018-17175 on `marshmallow` 3.2x
(Dependency-Track misreads the `3.0.0b9` bound), CVE-2022-48833 on kernel 7.3.6 (only 5.x
ranges), ffmpeg CVE-2025-25468/25469 (the bound is a git date).

### 4. Accepted risks

It is affected, and you decide to live with it for now (e.g. a `debian --action no-fix` row
Debian calls minor). Record it in Dependency-Track with a review date, so it carries over to
new versions and comes back by itself:

```bash
python3 -m vulnflow ignore --from accept.json --state EXPLOITABLE --response WILL_NOT_FIX \
    --review-by 2027-03-01            # dry run, then --apply; CAN_NOT_FIX when there is no fix
```

The finding is suppressed (gone from the lists and DefectDojo) until the review date; the
first `dt2dojo` round after it lifts the suppression and it shows up again, with a comment
saying why. `--review-by` works with the other states too, for a Not Affected you want to
look at again. In the UI, writing `review by 2027-03-01` in the analysis comment does the
same.

Not for `ignore`: `debian --action update` and `patches --osv` list real fixes (update the
image or package instead).

### Undo

```bash
python3 -m vulnflow unignore                 # dry run: everything vulnflow marked
python3 -m vulnflow unignore --from fp.json --apply   # only these rows
```

`unignore` restores the analysis each finding had before, but only where the finding is still
as vulnflow left it: a decision somebody made since stays. One finding at a time is also fine
in Dependency-Track's UI (Audit Vulnerabilities, the finding, Analysis).

### Sharing decisions as VEX

```bash
python3 -m vulnflow vex export --project container:app@1.2 > app.vex.cdx.json
python3 -m vulnflow vex export --team dev --out vex/          # one file per project
python3 -m vulnflow vex import vendor.vex.json --project container:app@1.2          # dry run
python3 -m vulnflow vex import vendor.vex.json --project container:app@1.2 --apply
```

`vex export` writes a project's decisions as CycloneDX VEX: every finding somebody decided
on, with its state, justification, response and, as `detail`, the latest comment (the
reason, who decided, the review date). It needs only the read-only `DT_API_KEY`.
Dependency-Track's own VEX export leaves the comments out.

`vex import` reads a VEX document somebody gave you (a vendor's CycloneDX VEX, OpenVEX
such as `govulncheck -format openvex`) from a file and applies only its `not_affected` and
`false_positive` statements to the project's open findings, like `ignore`: the same ledger
(`unignore` takes them back), the file and its author in the comment, and findings
somebody already triaged are left alone. Statements that something *is* affected are
listed and never imported. A statement matches by vulnerability id or alias and by
package URL (any version when the statement gives none); one about the document's own
product, with no package, covers the whole project. Nothing is fetched: download the
file yourself. Don't use Dependency-Track's VEX upload for this: it overwrites any
analysis, `affected` included, and keeps no ledger.

## Recommended routine

| When | What |
| --- | --- |
| Automatically | Agents upload daily; `dt2dojo` (every 30 min) runs `prune` first, then copies to DefectDojo; the [email reports](#email-reports) arrive daily (when something needs action) and every Monday |
| Weekly | [False positives](#false-positives-and-known-ok-findings) 1-2. `debian --action update` and `patches --osv`: what an image/package update would fix, input for the next Renovate merge. `python3 -m vulnflow machines`: hosts that stopped pushing (more than `--stale-days`, 2) |
| After an image update | Nothing: decisions carry over to the new tag, and the old tag is retired at the first `dt2dojo` round after the host's next agent run (2 days after its last upload if the host has no `host:` project). `python3 -m vulnflow prune` shows what the next round will do |
| Monthly | `python3 -m vulnflow unignore` (dry run): what vulnflow has marked, and what somebody changed since (`--apply --forget-changed` drops those from the ledger). `debian --action no-fix`: anything new to accept ([Accepted risks](#4-accepted-risks)) or that Debian has fixed since? `sync --dry-run`: teams without SBOMs |

## Email reports

Two digests and a post-quantum report, mailed by the server's own mail setup (`sendmail`: postfix, msmtp-mta,
nullmailer, whatever already delivers its cron mail). vulnflow holds no SMTP credentials.

Each mail has a Markdown text part and an HTML part with the same tables; mail clients
show the one they can.

| Report | When | Sent | Contents |
| --- | --- | --- | --- |
| daily | 06:30 | only when something needs action | the [fixes](#what-to-fix-first) that close the most findings, upstream updates to deploy, new P1/P2 alerts from OpenCVE, new CISA KEV entries that hit a finding or a followed vendor, new critical/high/KEV findings in Dependency-Track, hosts that stopped pushing |
| weekly | Monday 06:45 | always | the same, plus all of the week's new and resolved findings, open findings per team and severity, accepted risks (`eol`/`certified` projects and their review dates), vendor systems (open findings and how long the oldest has waited), projects without asset context, [clients' patch compliance](#laptops-and-desktops-patch-compliance), post-quantum readiness of the crypto libraries (`vulnflow pqc`), every upstream version |
| pqc | first Monday of the month, 07:05, only with `VULNFLOW_PQC_REPORT_TO` | always, to `VULNFLOW_PQC_REPORT_TO` (whoever owns the post-quantum migration) | post-quantum readiness in full: the rules and the release notes they come from, ready / not yet per team and library, the change since the last PQC report, every project not yet ready and those whose version the SBOM doesn't give, the host crypto facts of hosts with `crypto = true` the crypto in code from cdxgen and the device list's `crypto` column, most exposed first, each with the change since the last PQC report (#226) |

Set the recipient and install the timers once, as the user that runs `./vulnflow.sh`:

```bash
python3 -m vulnflow env-set <<<'VULNFLOW_REPORT_TO=you@example.org'
./vulnflow.sh schedule install    # systemd timers from deploy/timers/ (sudo); remove | status
./vulnflow.sh report weekly       # send one now
./vulnflow.sh report daily --always   # a daily even when there is nothing to act on
```

The post-quantum migration usually has its own owner (a person or a team list). Give it
its own recipient and rerun `schedule install`, which then enables the monthly
`vulnflow-report-pqc.timer` (without it, the timer stays off and the weekly's section is
the only PQC report):

```bash
python3 -m vulnflow env-set <<<'VULNFLOW_PQC_REPORT_TO=pqc-team@example.org'
./vulnflow.sh schedule install
./vulnflow.sh report pqc          # send one now (to VULNFLOW_REPORT_TO when no PQC recipient is set)
```

Both reports open with **Needs action** ([What to fix first](#what-to-fix-first)): the
fixes that close a P1/P2 or KEV finding, the P1/P2 or KEV findings no fix closes, and one
line each for the long tail. New findings that wait for a Debian fix are counted, not
listed, and don't make a quiet daily go out (KEV ones are listed).

The weekly adds the full fixes list and **Patch speed**, per team: how long the oldest
fix that could be applied has waited, how many hosts and images with open findings have
nothing left to apply, KEV findings still open (and the oldest) and how long the ones closed
in the last 90 days took, and how many findings wait for somebody else's fix (Debian, no
fixed version recorded, Go pseudo-versions). The days count from when a report first saw
the fix or the KEV finding (`cadence` in `data/report-state.json`, written by both kinds),
so they start at 0 after an upgrade.

New findings are listed internet-facing or exploited first, then those on a `critical`
asset, then the rest, and each has a **Projects** column: how many projects have that
component version open with the same vulnerability, and how many are `critical`
([Step 6 in use](exposure.md#step-6-in-use)).

Each finding listed in a report has a **Where** column: up to three paths on disk (syft's
locations, as `vulnflow where` shows them) and links to the CVE in DefectDojo (its search,
`DD_SITE_URL`) and to the component in Dependency-Track (the UI on `DT_PUBLIC_API_URL`'s
host and `DT_UI_PORT`, or `DT_PUBLIC_UI_URL`). In the HTML part they are clickable; they
point only at your own servers.

The alerts and the new KEV entries carry the same information as the chat messages: the
CVE's title, the products it matched and why it notified (new, added to KEV, more serious,
followed), and for a KEV entry the findings and teams it hits. A KEV entry that hits nothing
of ours is listed but doesn't make a quiet daily go out. The mail has no links, so the
OpenCVE link from chat is not there; the CVE ID is.

"New" is since the last report of the same kind, so the weekly covers the whole week. The
first run of each kind records a baseline and lists no changes. A finding is the same finding
on a new image tag or package version, so an upgrade that keeps a CVE does not report it
again; findings that were suppressed (`ignore`) count as resolved. The state is in
`data/report-state.json`. `python3 -m vulnflow report daily --no-save` previews a report
without recording it, and without `VULNFLOW_REPORT_TO` `./vulnflow.sh report` prints instead of
mailing. The daily report includes `check-updates`, so a separate nightly `check-updates` is
no longer needed.

## Newsletters

A per-team OSINT newsletter (`vulnflow/news.py`): security news that concerns what each team
runs, with links and why each item matched. No generated summaries.

| Mode | When | Content |
| --- | --- | --- |
| `weekly` | Monday 07:15 | everything new that matches the team, plus its notified alerts, new KEV entries that hit it and accepted risks to review within 14 days |
| `daily` | 07:00, only when there is something | only urgent items: the team's own systems, exploited (CISA KEV) or a public exploit |
| `alert <id>` | by hand | everything known about one CVE, GHSA id or keyword, now, to the teams it concerns |

```bash
./vulnflow.sh newsletter weekly --dry-run         # print it, mark nothing as sent
./vulnflow.sh newsletter alert CVE-2026-1001      # to the teams it concerns
./vulnflow.sh newsletter alert fortios --team network
./vulnflow.sh schedule install                    # the daily and weekly timers, with the reports
```

Feeds and addresses are in `machines.toml` (see `machines.example.toml`): `[news.feeds.<name>]`
with `url`, `kind` (`advisory`, `cert`, `exploit` or `news`) and optionally `teams` (a vendor's
PSIRT feed goes whole to the team that runs the product); `[news.teams.<team>]` with `to`
and extra `keywords`. A team without `to` goes into one mail to `VULNFLOW_REPORT_TO`.

An item matches a team when it names a CVE or GHSA id that is open in the team's
Dependency-Track findings or was alerted to it, or one of its keywords as a whole word: the
vendors and products it follows in OpenCVE, the names of the vulnerable components in its
projects, and its own keywords. Items about the same CVE become one entry with all links.
Order: the team's own systems first, then exploited or public exploit, then the rest.

Feeds are downloaded whole and filtered on the server: nothing is ever searched for per
keyword, product or CVE, so no feed host learns what a team runs. `alert <id>` only uses
what is already there (the feeds, Dependency-Track, the cached KEV catalog). What was sent
is recorded per mode in `data/news-seen.json` (90 days), so nothing is sent twice.

## Look up a CVE

Ad-hoc look-up of any CVE with the same priority logic:

```bash
$ python3 -m vulnflow enrich CVE-2021-44228 CVE-2025-0001
CVE-2021-44228: P1 Act | KEV=yes EPSS=1.0000 (p100) sightings={'exploited': 1424, ...} | in CISA KEV (ransomware use); ...
CVE-2025-0001: P4 Watch | KEV=no EPSS=0.0056 (p47) sightings={'published-proof-of-concept': 3, 'seen': 10} | no CVSS (likely unenriched in NVD ...)
```

(Real output from 2026-11-19.)

## Updates

`./vulnflow.sh check-updates` (also part of the daily [email report](#email-reports)) compares, for
DefectDojo, OpenCVE, Dependency-Track, DefectDojo's Valkey, syft and cdxgen, the newest upstream GitHub
release that is at least 7 days old, the version pinned in the repository
(`DD_REF`/`OPENCVE_REF` in `.env.example`, the image tags in
`stacks/dependency-track/docker-compose.yml`, the valkey image in
`stacks/defectdojo/override.yml`, `SYFT_VERSION`/`CDXGEN_VERSION` in
`deploy/forgejo/sbom.yml`) and the running one:

```text
DefectDojo: running 3.5.200, pinned 3.5.201
  UPDATE 3.5.202 released 2026-11-20: bump DD_REF in .env.example after the AGENTS.md checks
  READY  3.5.201 is pinned: ./vulnflow.sh upgrade dojo
  new    3.5.300 (cooldown until 2026-12-01)
```

- **UPDATE**: bump the pin in the repository (Dependency-Track: Dependabot opens the PR).
- **Valkey** is pinned in the DefectDojo overlay ahead of `DD_REF` and bumped by hand (tag
  and digest; Dependabot doesn't read that file). Its release notes say `Upgrade urgency
  SECURITY` when the cooldown is worth skipping. READY means `./vulnflow.sh dojo-up`: Valkey
  only holds DefectDojo's Celery queue and cache.
- **syft and cdxgen** only run in the CI of the repositories that copied
  `deploy/forgejo/sbom.yml`, so they have no running version. Dependabot doesn't read their
  pins: bump them by hand (cdxgen with both sha256), then update the copies, which
  `check-updates` can't see.
- **READY**: on the server, `git pull` and `./vulnflow.sh upgrade dojo|opencve|dtrack`. It dumps
  that stack's databases to `data/backups/` (newest 5 kept), sets the version in `.env` and
  reruns the stack's setup steps (clone/checkout, build, migrations on start, bootstrap).
  `./vulnflow.sh upgrade dojo 3.5.202 --now` takes a version that is not the reviewed pin.

**Unattended: `./vulnflow.sh upgrade auto`.** For the server's update script, after `git pull`
and `./vulnflow.sh glue-up`. For each installed stack (Dependency-Track, DefectDojo, OpenCVE,
and the chat when installed) it compares every service's pinned image, from the stack's
compose files in the repository, with the image its container was created from (tag and
digest, so a Dependabot digest bump counts), and `DD_REF`/`OPENCVE_REF` in `.env.example`
with `.env` (only forward: a version deployed with `--now` stays until the pin passes it).
A stack with something pending gets the same as `upgrade`: a dump to `data/backups/`, the
stack's setup steps, then its health URL must answer within 15 minutes. One stack's failure
doesn't stop the others.

- A **postgres major version change** (say 18 to 19) is never done automatically: the old
  data directory doesn't start under the new major without a dump and restore into a new
  volume. That stack is left as it is and reported as needing a person.
- When anything was pending, the result goes to `VULNFLOW_REPORT_TO` through the host's
  `sendmail`: per stack what changed, the dump, the outcome and, on failure, the back-out
  and the end of the log. Nothing pending: no mail.
- Exit code 1 when a stack failed, needs a manual upgrade, or the mail could not be sent,
  so a cron wrapper that only shows failing output still tells you.
- `--dry-run` only lists what is pending (exit 0). A lock (`data/upgrade.lock`) keeps two
  runs apart.
- **OpenCVE's own images** (webserver and Airflow, built on the server from upstream's
  Dockerfiles) are rebuilt without the build cache, with the base images pulled again,
  once the oldest is `VULNFLOW_REBUILD_DAYS` days old (`.env`; default 1, 7 for weekly, 0
  for never). Their versions don't change, so no pin would bring Debian's and the base
  images' fixes: an image built once collects findings (one went from 2 to 34 in four
  weeks). The rebuild runs like an upgrade (dump, OpenCVE's setup steps, health check), but
  first tags the images it replaces `:previous`, because a rebuild also takes new releases
  of Python packages upstream leaves unpinned (celery 5.7 once broke the Airflow worker).
  If the stack doesn't come up healthy, the `:previous` images are put back and the mail
  says REBUILD FAILED. A successful rebuild sends no mail. `./vulnflow.sh opencve-rebuild`
  does it now.

The migrations the stacks run on start can't be undone: the dump taken just before is the
way back.

**New settings after a `git pull`.** `./vulnflow.sh env-sync` adds the keys that are new in
`.env.example` to `.env`, each with its comment lines and default value, after the key
that comes before it in the example. Values already in `.env` are never changed, and keys
the example doesn't know are only listed (the `VULNFLOW_CHAT_WEBHOOK_<NAME>` keys
`mm-bootstrap` writes are expected). No output means there is nothing to do. `--dry-run` shows
what it would add. `./vulnflow.sh init`, and so `setup`, runs it too, before it fills in empty
secrets.

**`poc.sh` is now `vulnflow.sh`.** The old name still works for now: `poc.sh` is a shim
that prints a warning and runs `vulnflow.sh`, so cron entries, shell history and timers
installed before the rename keep running. It will be removed in a later release. Timers
installed with the old name call `poc.sh` until you rerun `./vulnflow.sh schedule install`;
`./vulnflow.sh status` warns while they do.
