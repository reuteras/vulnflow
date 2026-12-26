# SBOMs: what gets matched

[Back to the README](../README.md). Dependency-Track matches CVEs against SBOMs. Your
own machines push theirs with the agent; other servers and apps can be scanned by hand or
from CI.

## Where findings come from

Every finding in Dependency-Track (and so in DefectDojo) belongs to a project that one of
these sources uploads. The `kind-*` and `source-*`/`ci-*` tags let you filter by source in
DT and DefectDojo.

| Source | What it covers | DT project | Tags | Owner | Updated | Details |
| --- | --- | --- | --- | --- | --- | --- |
| Push agent, host scans | Linux servers (dpkg/rpm/apk, Homebrew, uv/pipx/cargo/npm tools) and Macs (Homebrew, app bundles, language tools) | `host:<host>` | `kind-host` / `kind-laptop`, `group-<group>` | the host's `team` (sysadm, users) | daily | [Own machines](#own-machines-push-agents) |
| Push agent, containers | every running docker/podman image on the host | `container:<image>@<tag>` | `kind-container`, `host-<host>` | `containers_team` (dev) | daily | [What the agents upload](#what-the-agents-upload) |
| Push agent, code | a directory with code and its installed dependencies (`[code.<name>]`) | `code:<name>` | `kind-app`, `host-<host>` | the entry's `team` (dev) | daily | [What the agents upload](#what-the-agents-upload) |
| CI pipelines | an app, per release (`scripts/ci-sbom-upload.sh`) | your `PROJECT_NAME` | `kind-app`, `TEAM_TAG` | `TEAM_TAG` (dev) | per release | [SBOM of an app](#sbom-of-an-app) |
| Forgejo Actions | a repository's checkout, from the runner on the tailnet | `<repository>` | `kind-app`, `ci-forgejo` | `DT_TEAM` (dev) | push to `main`, tags, daily | [From Forgejo Actions](#from-forgejo-actions) |
| GitHub releases | the SBOM a release attaches, pulled by `github-sboms` | `<name>` from `[github.<name>]` | `kind-app`, `source-github` | the entry's `team` | each `dt2dojo` round, re-uploaded daily | [From GitHub releases](#from-github-releases) |
| Device list | network and appliance devices in `devices.csv`, one CPE each | `net:<name>` | `kind-net`, `source-devices`, `flag-vendor` | the row's `team` (network) | each `dt2dojo` round, re-uploaded daily | [From a device list](#from-a-device-list) |
| By hand | a server without the agent (`scripts/host-sbom.sh`), or any SBOM file (`upload-sbom`) | `host:<host>`, or `--name` | `kind-host`, or `--tag` | `--team` | when you run it | [SBOM of a server](#sbom-of-a-server) |

`prune` retires a `kind-*` project version after 7 days without an upload, which is why the
automatic sources re-upload at least daily; a by-hand or release-only upload drops out of
the lists a week later unless it is repeated.

Products with no SBOM at all (SaaS, appliances not in the device list) produce no findings
here: they are watched through OpenCVE subscriptions instead
([Teams, tiers and where things live](concepts.md)).

## Feeding SBOMs

```bash
# an application, from CI (GitLab/GitHub/Jenkins); needs syft + jq
# (Forgejo on the tailnet: see "From Forgejo Actions" below)
DT_URL=... DT_API_KEY=... PROJECT_NAME=ärendesystem PROJECT_VERSION=2.4.1 \
  TEAM_TAG=team-dev ./scripts/ci-sbom-upload.sh

# a Linux server (installed packages), tagged for the sysadmin team
sudo ./scripts/host-sbom.sh sysadm

# or by hand
python3 -m vulnflow upload-sbom --team dev --name myapp --version 1.0 --file bom.cdx.json
```

## SBOM of a server

Owned by the sysadmin team. For your own machines the [push agent](#own-machines-push-agents)
does this daily; the commands below are the one-off, by-hand way. On the vulnflow host
itself:

```bash
sudo ./scripts/host-sbom.sh sysadm
```

For **another server**, keep the DT key off it: generate the SBOM there and copy only the
file over.

```bash
# on the app server (excludes as in scripts/host-sbom.sh)
sudo syft scan dir:/ --exclude './proc/**' --exclude './sys/**' --exclude './dev/**' \
  --exclude './run/**' --exclude './home/**' --exclude './tmp/**' \
  --exclude './var/lib/docker/**' -o cyclonedx-json=host.cdx.json -q

# on the vulnflow host
python3 -m vulnflow upload-sbom --team sysadm --name "host:app01.example.org" \
  --version debian-13 --file host.cdx.json --tag kind-host
```

nginx and the system `python3` are Debian packages, so they show up here as
`pkg:deb/debian/...` components and are matched against Debian's advisories, including
fixes Debian backported without changing the upstream version.

## SBOM of an app

Owned by the dev team.

Scan the deployed app directory *with its venv*, so the SBOM lists the exact installed
versions:

```bash
syft scan dir:/srv/myapp -o cyclonedx-json=myapp.cdx.json -q
python3 -m vulnflow upload-sbom --team dev --name myapp --version 1.4.0 \
  --file myapp.cdx.json --tag kind-app
```

Better: do it in CI on every release with [`scripts/ci-sbom-upload.sh`](../scripts/ci-sbom-upload.sh)
(scans the checkout or image, uses a DT key with only upload permissions), so each released
version gets its own DT project version.

## From Forgejo Actions

A Forgejo server on the tailnet can push SBOMs straight to Dependency-Track from its runner,
on every push to `main`, on tags and once a day. Per repository:

1. On the vulnflow server, make the repository its own upload-only key:

   ```bash
   python3 -m vulnflow ci-key myapp          # team ci-myapp; key in data/ci/myapp/key
   ```

   The team `ci-<name>` has only `BOM_UPLOAD` and `PROJECT_CREATION_UPLOAD`, like an
   agent's: the key can create its project and upload SBOMs, and read nothing back.
   Rerunning keeps a key that still works (`--rotate` for a new one); `ci-revoke myapp`
   deletes the team and its keys. The command prints the `DT_URL` to use
   (`VULNFLOW_AGENT_DT_URL` or `DT_PUBLIC_API_URL`, the `tailscale serve` address).
2. In the repository's settings, under Actions: the secret `DT_API_KEY` (the key file's
   content), the variable `DT_URL`, and the variable `DT_TEAM` if the owner is not `dev`.
3. Copy [`deploy/forgejo/sbom.yml`](../deploy/forgejo/sbom.yml) to
   `.forgejo/workflows/sbom.yml` in the repository. It installs syft (pinned, checksum
   verified; a `# renovate:` comment for Renovate's `customManagers:githubActionsVersions`
   preset), scans the checkout and uploads the SBOM as project `<repository>`, version
   `git describe --tags --always`, tags `team-<team>`, `kind-app` and `ci-forgejo`.
4. Optional: the repository variable `CBOM=true` also inventories the crypto the code calls
   for the post-quantum plan (#226), with cdxgen 13.12.0's single-file binary (exact version
   and sha256 in the workflow, bumped by hand; `check-updates` says when, for syft too). It runs in its own step without the DT key or the job's tokens,
   with installs off (`--no-install-deps`) and in cdxgen's secure mode unless the job runs
   as root, which secure mode refuses. Its `cryptographic-asset` components are added to
   syft's SBOM (an upload replaces the project's components, so it is one upload), each
   with its OID and parameter set as version so Dependency-Track doesn't merge them. If
   cdxgen fails, the SBOM goes up without them. It is a hint, not an inventory: in our tests 13.12.0
   found crypto in JS/TS sources only (Python and Go came out empty). `python3 -m vulnflow pqc`
   and `report pqc` list the algorithms per project, quantum-vulnerable first.

Its first step asks `DT_URL/api/version`. If that fails, the job container can't reach
Dependency-Track:

- **Tailscale ACL:** the runner's host must reach the vulnflow server on TCP 8180, as the
  agents do.
- **DNS:** the job runs in a container on a Docker network, and Docker gives containers
  the host's upstream resolvers, not the host's own split DNS (systemd-resolved sending
  `*.ts.net` to Tailscale), so the MagicDNS name may not resolve there. Point the job
  containers at Tailscale's resolver (`--dns 100.100.100.100` in the runner config's
  `container.options`) or run them on the host network (`container.network: host`).

A link checker in the repository's own CI (MegaLinter's lychee) reads the syft download URL
in the workflow as a link and gets a 404, because `${SYFT_VERSION}` is only filled in when
the job runs. Add `https://github.com/anchore/syft/releases/download/` to the repository's
`.lycheeignore` (and `https://github.com/cdxgen/cdxgen/releases/download/` with `CBOM=true`).

The daily run matters: `prune` deactivates the newest version of a `kind-*` project after
7 days without an upload, so a repository that only uploaded on releases would drop out of
the lists. Each commit makes a new version; the old ones are retired two days after a
newer one is uploaded.

Copies made before the template took the project name from `GITHUB_REPOSITORY` fail every
scheduled run with `curl: (22) ... error: 400`: Forgejo's `schedule` event has no
`github.event.repository`, so the project name was empty. Push runs still work, which hides
it until `prune` retires the project. Copy the template again.

## From GitHub releases

A project that builds on GitHub can't reach Dependency-Track when vulnflow is only on the
tailnet. vulnflow pulls instead: the project's release workflow attaches a CycloneDX SBOM
to each release, and every `dt2dojo` round (`python3 -m vulnflow github-sboms` by hand)
downloads the newest one and uploads it. GitHub holds no Dependency-Track key and no
tailnet access, so a compromised workflow or a fork's pull request can't reach your
network.

```toml
# machines.toml (not in git)
[github.someapp]                 # the Dependency-Track project name
repo  = "owner/someapp"
asset = "*.cdx.json"             # default
team  = "dev"
```

- The newest release that is neither a draft nor a prerelease, project `<name>`, version
  = the release tag, tags `team-<team>`, `kind-app` and `source-github`.
- An SBOM that isn't CycloneDX JSON, or lists no package, is refused. Check yours: an SBOM
  of the built wheel (`syft scan dir:dist/`) has no components. Scan an environment the
  release is installed in instead.
- The newest release is uploaded again once a day, also when nothing changed, because
  `prune` retires the newest version after 7 days without an upload; older releases are
  retired two days after a newer one arrives. `data/github-sboms.json` records what was
  uploaded when; `--force` uploads now, `--dry-run` downloads and checks only.
- Public repositories need no token. `VULNFLOW_GITHUB_TOKEN` (read-only) only raises the
  API limit and is never sent with the download, which must be under
  `https://github.com/<repo>/releases/download/`.

### Verifying the signature (cosign)

The checks above say what is in the SBOM, not who made it. If the release workflow signs
its assets with keyless cosign (`<asset>.sig.bundle` next to each asset), say whose
signature to accept:

```toml
[github.someapp]
repo   = "owner/someapp"
verify = { identity = "https://github.com/owner/someapp/.github/workflows/publish.yml@refs/tags/*" }
# issuer = "https://token.actions.githubusercontent.com"   # default
```

- `identity` is the certificate identity (the signing workflow and ref). `*` is the only
  wildcard; the rest must match exactly, from start to end. Look it up with
  `cosign verify-blob --bundle … --certificate-identity-regexp '.*' …` on a real release
  and read the identity in the error, or from the certificate in the bundle.
- With `verify`, `<asset>.sig.bundle` is downloaded too and `cosign verify-blob` checks the
  asset. A missing bundle, an unsigned or tampered asset, or a signature from another
  identity gives an error, nothing is uploaded, and Dependency-Track keeps the previous
  upload. Without `verify` nothing changes.
- cosign is a pinned, checksum-verified binary in the glue image (`deploy/Dockerfile`:
  `COSIGN_VERSION` and the two sha256 values, bumped by hand). The Sigstore bundle needs
  X.509 and transparency-log proof checks, which the standard library can't do. If cosign
  is missing (running outside the image), a `verify` entry fails closed.

## From a device list

Network and appliance devices (firewalls, switches, hypervisors, UPS cards) have no agent,
and their firmware changes too often to keep in `machines.toml`. Export them from the
system that has their versions (NetBox, Ansible facts, the vendor's management system, the
CMDB) to `devices.csv` in the repository root, starting from `devices.example.csv`. Like
`machines.toml` it names your devices, so it is not in git or the image
(`VULNFLOW_DEVICES` in `.env` if it lives elsewhere; a `.json` file holds a list of objects
with the same keys).

```csv
name,team,vendor,product,version,part,cpe,exposure,input,criticality,eol,certified,review,crypto
fw-edge-01,network,fortinet,fortios,7.4.3,,,internet,public,critical,,,,tls=x25519;cert=rsa-2048
sw-core-01,network,,,,,cpe:2.3:o:cisco:ios_xe:17.9.4:*:*:*:*:*:*:*,internal,staff,high,,,,
```

- `vendor`, `product` and `version` are NVD names and the running version; they make the
  CPE `cpe:2.3:<part>:<vendor>:<product>:<version>:*:*:*:*:*:*:*` (`part` `o` by default,
  `h` for hardware, `a` for an application). Or give a full `cpe`. Look the names up in
  NVD's CPE dictionary: they are lower case (`fortinet`, `fortios`).
- `exposure` … `review` are the device's asset context, as in `machines.toml`
  ([Exposure](exposure.md#step-5-in-use)). A `[projects."net:<name>"]` there overrides them.
  Every device is also flagged `vendor` (tag `flag-vendor`): the weekly report lists it under
  vendor systems with the age of its oldest open finding. The `vendor` column is the NVD
  vendor name, not that flag.
- `crypto` (optional) is for the post-quantum inventory (#226): what the device uses,
  entered by hand, because nothing scans a network device. `;`-separated
  `<use>=<algorithm>` (or a bare algorithm), with the names the device's configuration
  shows: `ssh=curve25519-sha256;tls=x25519;cert=rsa-2048;ipsec=ecp384`; in a `.json` list
  also a list of such strings. At most 20. The algorithms go into the device's SBOM as
  CycloneDX 1.6 `cryptographic-asset` components, and `vulnflow pqc` and `report pqc`
  ("Device crypto") list each device's algorithms as quantum-vulnerable, post-quantum or
  other. Nothing is looked up.
- Lines starting with `#` are comments. A wrong value (unknown team, a name that isn't an
  NVD name, a version with `:`) stops the run with the row number.

Each `dt2dojo` round uploads every device as project `net:<name>`, version = the device's
version, tags `team-<team>`, `kind-net` and `source-devices`, with one component: the
device and its CPE (and its `crypto` algorithms). A device is uploaded again when its
version, team or `crypto` changes and about
once a day otherwise, because `prune` retires a project after 7 days without an upload.
So a device dropped from the list is retired a week later, and after a firmware upgrade
the old version is retired as a superseded one. Dependency-Track sets tags only when it
creates a project version: a device moved to another team keeps its old team tag until
its next version.

```bash
python3 -m vulnflow device-sboms --dry-run   # check the list, upload nothing
python3 -m vulnflow device-sboms             # upload what is due (dt2dojo does this)
python3 -m vulnflow device-sboms --force     # upload every device now
```

`./vulnflow.sh glue-up` mounts the list into `dt2dojo` when it exists. It uses `DT_API_KEY`,
like the GitHub releases. Matching needs NVD to have CPEs on a CVE, which often comes late:
keep the OpenCVE product subscriptions as the early warning.

## Own machines (push agents)

The vulnflow server is always on and every machine **pushes** to it; nothing connects to
the machines. Each server and MacBook runs `scripts/vulnflow-agent.py` once a day (systemd
timer on Linux, launchd on macOS). The agent builds the machine's SBOMs locally with syft,
Homebrew and the app bundles and uploads them to Dependency-Track over the tailnet
(`https://<host>.<tailnet>.ts.net:8180`, see [Reach the UIs](install.md#1-reach-the-uis)). Ownership is
split three ways: **sysadm** gets the servers, **users** the MacBooks, **dev** the code and
containers.

```mermaid
flowchart LR
  subgraph setup["Once per change to machines.toml"]
    toml["machines.toml"] -- "vulnflow agent-bundle" --> bundle["config.json + key<br/>per host"]
  end

  subgraph hosts["Own machines, once a day"]
    srv["Linux server: systemd timer<br/>system · containers · brew · code"]
    mac["MacBook: launchd<br/>brew · languages · apps"]
  end

  subgraph server["vulnflow server"]
    dt["Dependency-Track"]
    d2d["dt2dojo"]
    dd["DefectDojo"]
    mach["vulnflow machines<br/>STALE: stopped pushing"]
  end

  bundle -- "Ansible / install-macos.sh" --> srv
  bundle --> mac
  srv -- "SBOMs, HTTPS :8180 over the tailnet<br/>upload-only key, one DT team per host" --> dt
  mac --> dt
  dt --> d2d --> dd
  dt -. "last upload per host" .-> mach
```

### Your hosts: `machines.toml`

Host names and what runs where are targeting data, and this repository is public. They live
in `machines.toml` next to `.env`, which is gitignored and dockerignored in the same way;
the committed [`machines.example.toml`](../machines.example.toml) has placeholders only. Keep the
real file in a private place (your Ansible repo or vault) and copy it to the server
(`VULNFLOW_MACHINES` in `.env` if it lives elsewhere).

```toml
[groups.servers]                 # shared settings for the hosts in the group
team  = "sysadm"
kind  = "linux"
scans = ["system", "containers"]
hosts = ["server1", "server2", "server3"]

[groups.laptops]
team  = "users"
kind  = "macos"                  # default scans: brew, languages, apps
hosts = ["laptop1", "laptop2"]

[hosts.server1]                  # per-host override (or a host without a group)
scans = ["system", "brew", "containers"]

[code.myapp]                     # application code on one of the hosts, owned by dev
host = "server1"
path = "/srv/myapp"
```

`python3 -m vulnflow machines` lists the hosts by group. Once Dependency-Track is up it also
shows each host's last upload and marks hosts as `STALE` when they haven't pushed for
`--stale-days` (default 2) or never did; the exit code is 1 then. With push, a machine that
has gone quiet is the failure you would otherwise not notice. `./vulnflow.sh status` runs it.

A host whose agent isn't the one in the server's checkout gets `agent outdated` on its line
(the agent puts a hash of its own file in the host's SBOM), and `agent unknown` when it was
installed before agents reported that. Rerun the installer on that host
([Rolling out the agents](#rolling-out-the-agents)); the line is clean after its next upload.
It doesn't change the exit code.

### Rolling out the agents

On the server, after a change to `machines.toml`:

```bash
python3 -m vulnflow agent-bundle --all          # or: agent-bundle server1 laptop2
```

This writes `data/agents/<host>/config.json` (what to scan, project names and tags,
`cpe_map`, the DT URL from `VULNFLOW_AGENT_DT_URL` or `DT_PUBLIC_API_URL`) and
`data/agents/<host>/key` (directory 700, files 600). Every host gets **its own**
Dependency-Track team `agent-<host>` with only `BOM_UPLOAD` and `PROJECT_CREATION_UPLOAD`:
a key taken from a laptop can upload SBOMs but can't read the portfolio. Rerunning keeps a
key that still works (`--rotate` forces a new one). `agent-revoke <host>` deletes that team
and every key of that host, for example when a laptop is lost.

With Dependency-Track's portfolio access control on (`vulnflow dt-acl`, run by
`dt-bootstrap`, `agent-bundle`, `ci-key` and hourly by `./vulnflow.sh schedule`), such a key
can also only **write its own projects**: `host:<host>`, its `code:*` projects and, with the
`containers` scan, its own `container:*` projects (version `<tag>+<host>`; legacy versions
without a host stay shared by every container-scanning host). Without it, any upload key
could replace any project's SBOM, e.g. empty `host:vulnflow`'s. DT maps a project an upload
creates to that key's team, so a host's new container project is writable at once; `dt-acl`
maps the rest within the hour.
Only upload keys are confined: every team that holds neither `BOM_UPLOAD` nor
`PROJECT_CREATION_UPLOAD` (people who view or manage, new teams included within the hour),
vulnflow's own teams (`vulnflow`, `vulnflow-maintenance`) and Administrators get
`PORTFOLIO_ACCESS_CONTROL_BYPASS` and see every project. Upload teams never get it: that
includes DT's default `Automation` team, whose key could otherwise write every project.

Then, per host, as the user the agent should run as (both installers fetch script, units
and bundle from the server in one ssh; `--uninstall` removes the agent):

| | Linux server (runs as the installing user) | MacBook (runs as the user) |
| --- | --- | --- |
| agent | `/usr/local/lib/vulnflow-agent/vulnflow-agent.py` (root, 644) | `~/.local/share/vulnflow-agent/vulnflow-agent.py` |
| bundle | `/etc/vulnflow-agent/config.json` + `key` (the user, 600) | `~/.config/vulnflow-agent/config.json` + `key` (600) |
| timer | [`deploy/agent/install-linux.sh`](../deploy/agent/install-linux.sh) `server:path/to/vulnflow` (a directory on the vulnflow server itself): installs [`vulnflow-agent.service`](../deploy/agent/vulnflow-agent.service) + `.timer` with `User=`/`Group=` of whoever runs it (`vulnflow-agent.service.d/user.conf`), and with `containers_as = "root"` the root, containers-only instance | [`deploy/agent/install-macos.sh`](../deploy/agent/install-macos.sh) `server:path/to/vulnflow` does all of it: fetches script, plist and bundle in one ssh, installs [`local.vulnflow.agent.plist`](../deploy/agent/local.vulnflow.agent.plist) and loads it (`--uninstall` removes it) |
| tools | syft (pinned), python3; for `containers` docker, or podman with `systemctl enable --now podman.socket` | syft (`brew install syft`); macOS's own `/usr/bin/python3` (3.9) is enough |

The agent is one standard-library-only file and needs nothing else. It runs as the user
who installed it, never as root: the package databases are world-readable (on a Debian 13
server a scan as a user found everything the root scan had; it can't read `/root` and a
few root-only directories), docker works through the `docker` group, and the brew scan
needs the Homebrew owner, since Homebrew refuses root. The agent refuses a user config as
root, so a unit without its `User=` drop-in fails instead of running as root.

Only one thing needs root: a containers scan that has to see root's podman (syft's
`podman:` source talks to the API socket, so enable `podman.socket`) or other users'
rootless podman. For that host set `containers_as = "root"` in machines.toml: the bundle
then gets `config-root.json`, the user instance leaves containers out, and
`vulnflow-agent-root.service` runs as root with only the containers scan. Its config is in
`/etc/vulnflow-agent-root/` (root, 600), so the agent's user can't change what root runs;
the agent refuses any other scan with it, and as root it runs only tools in the OS's own
directories (`/usr/bin`, `/usr/local/bin`, … : syft from the `.deb`, not from Homebrew)
that root owns all the way up. Rootless podman containers are found through their `conmon`
processes: the root instance lists them as their user and has that user export each image
as an OCI archive on stdout into a file under `/var/tmp` (deleted after the scan; needs
room for the largest image), which syft then scans as that same user: root never parses
an image a user built. syft itself unpacks every image under a private
directory in `/var/tmp` (its `TMPDIR`), not `/tmp`, which is often a tmpfs smaller than a
large image (Debian 13: half the RAM). Podman never gets a path: rootless podman runs in
the user's mount namespace, which can't see the unit's private `/var/tmp`. Forgejo runner
containers only live while a workflow runs and are skipped: the job (`…_WORKFLOW-<sha256>_JOB-…`),
a docker action's step (`FORGEJO-ACTIONS-TASK-<n>-WORKFLOW-…_STEP-…`, e.g. MegaLinter) and
services. Before 2026-11-24 the step containers were scanned (MegaLinter showed up as
`container:ghcr.io/oxsecurity/megalinter-python`); `prune` retires that project once it
stops being uploaded. The system scan skips home directories, caches (`/var/cache`, `/root/.cache`),
container storage (docker, containerd, podman) and kernel modules (`ProtectKernelModules`
hides them from the unit anyway; the kernel itself comes from `/boot` and dpkg), and no SBOM carries
syft's per-file entries (`SYFT_FILE_METADATA_SELECTION=none`): on a Debian server those are
40,000+ files Dependency-Track can't match. Try it by hand first:

```bash
python3 /usr/local/lib/vulnflow-agent/vulnflow-agent.py --dry-run         # scan, upload nothing
python3 ~/.local/share/vulnflow-agent/vulnflow-agent.py --out /tmp/sboms # write the SBOMs
```

On a host whose bundle scans containers, `install-linux.sh` also installs
[`vulnflow-agent-sample.service`](../deploy/agent/vulnflow-agent-sample.service) + `.timer`
(root, every 2 hours, #225). It reads `/proc/<pid>/maps` of each container process (the
files it has mapped, as the container sees them) and records them per image ID in
`/var/lib/vulnflow-agent/loaded.json` (root, 644). That's all it does: no syft, nothing
copied out of a container, no config or key. The daily run, as the user or as root, maps
those files to packages with syft's file lists from its own scan and adds a
`vulnflow-loaded` component to the image's SBOM: how many samples since when, and the
packages with a shared library that no sample saw loaded. Only OS packages (deb, apk, rpm)
with a shared library are judged: scripts and data are read, not mapped, and a Python, npm
or Rust package's library loads on import, which an app may do only when a request needs
it. Samples also can't see a program that runs between them, so a package is never listed
when something could load it on demand: a program that isn't running, a language module or
a plugin, in the package itself or in any package that depends on it (syft's dependencies
from the same scan; an image without them isn't judged). In mealie, ffmpeg runs only when a
recipe is imported from a video, so libxml2 (which ffmpeg's libavformat needs) stays
forwarded. An image whose container has
a `HEALTHCHECK` that runs another program (a shell, curl) isn't judged, since such a
program loads its libraries between samples. The server only trusts lists made by the
current rule (`vulnflow:loaded:rule`); until a host's agent is updated its images count as
not judged. Rootless podman images aren't judged yet:
their file lists come from the user's syft, which root doesn't parse. When an image
sampled for at least 7 days maps a file for the first time, the sampler starts the daily
run's unit at once, so the upload doesn't wait a day.

```bash
sudo systemctl start vulnflow-agent-sample.service   # one sample now
sudo journalctl -u vulnflow-agent-sample
```

Tailscale ACLs: the machines only need to reach the vulnflow server on TCP 8180.

### What the agents upload

| Project | From | Owner (tag) | Version |
| --- | --- | --- | --- |
| `host:<host>` (`kind-host` / `kind-laptop`, `group-<group>`) | the host scans, merged into one SBOM | the host's `team` (sysadm, users) | probed from the OS, e.g. `debian-13`, `macos-15.1` |
| `container:<image>` (`kind-container`, `host-<host>`) | the `containers` scan: every running image of docker, root's podman and users' rootless podman (once; runner jobs skipped) | `containers_team` (dev) | the image tag and the host: `<tag>+<host>` |
| `code:<name>` (`kind-app`, `host-<host>`) | `[code.<name>]`: a directory with the code and its installed dependencies | the entry's `team` (dev) | `git describe`, or `version` |

A container project is the image name, with the image tag and the host as its version:
`container:nginx@1.31.10-alpine+hetzner`. The same image and tag on two hosts is two
projects, each ranked with its own host's context (exposure, criticality) and writable only
by that host's upload key; the triage commands print the version for that reason. An image
tag can't contain `+`, so the host part is unambiguous.

Before 2026-12-05 the version was the tag alone, and the same image and tag on two hosts was
one shared project: each host's upload replaced the other's components, it was ranked with
the context of the host that created it, and the other hosts got HTTP 403 until the hourly
`dt-acl` mapped them. An agent still on the old version keeps uploading such shared
projects, and `dt-acl` still maps every container-scanning host to them. When an updated
agent uploads, `prune` treats `<tag>+<host>` as a new version of the same image on that host:
it carries the decisions over and retires the old project.

New versions and old ones (`prune`, run by `dt2dojo` at the start of every round, every 30
minutes, so shortly after the agents' daily uploads). Dependency-Track keeps a decision per
project, component and CVE, so a Not Affected on `container:searxng@2026.11.15` would not
apply to `@2026.11.17`, and nothing retired the old version. Per project name and host
(`host-<host>` tag):

- **Carried forward:** a suppressed decision on one version (Not Affected, False Positive,
  or an accepted risk: Exploitable with response Will Not Fix / Can Not Fix) is copied to
  the other active versions for the same component build (identical package URL) and CVE,
  where nobody has triaged the finding yet, with its justification and response. The
  comment says `Carried forward from <project>@<version>: <original reason>; via vulnflow`,
  so `unignore --from` reverts a copy.
- **Shown again after the review date:** a suppressed decision whose comment says `review
  by YYYY-MM-DD` (`ignore --review-by`) is unsuppressed after that day, keeping its state:
  it is back in the lists and in DefectDojo. Copies keep the date, so all versions come
  back together.
- **Deactivated:** a container or code project its host's last agent run did not upload
  (the host's own `host:<host>` project is an hour or more newer): the container was
  removed, or its scan failed (the agent log says which). Otherwise a version not uploaded
  for 2 days while a newer one exists, or the newest one when nothing uploaded it for 7
  days (the host is gone). Its findings in DefectDojo are closed first, by re-importing an
  empty list into its test.
- **Reactivated:** an inactive version uploaded again after it was deactivated: a
  rollback, a container whose scan works again, or a version that runs next to a newer one
  (two postgres containers on one host) and was deactivated while its host was offline.

It uses its own key, `DT_MAINTENANCE_API_KEY` (team `vulnflow-maintenance`, created by
`dt-bootstrap`): writing analyses and (de)activating projects needs `VULNERABILITY_ANALYSIS`
and `PORTFOLIO_MANAGEMENT`, and the latter also allows deleting projects in DT 5.2.2, so the
glue's own key stays read-only. Without that key `dt2dojo` says `skip prune`. `vulnflow
prune` shows what the next round would do (`--apply`, `--superseded-days`, `--gone-days`).
Only projects the agents make (`kind-*` tag) are touched, and never one that was not
uploaded yet.

Python packages installed with apt (`python3-urllib3` and so on) are listed once, as the
Debian package. syft also reads their `dist-info` under `/usr/lib/python3/dist-packages/` and
reports them a second time as `pkg:pypi/...` with the upstream version, which matches every
CVE Debian has backported a fix for (47 findings on four Debian hosts on 2026-11-24, all
such copies). The agent drops a PyPI component whose every location is in that directory;
packages pip installed (`/usr/local/...`, a venv's `site-packages`) stay. syft writes a
`dir:/` scan's paths without the leading slash (`usr/lib/python3/...`, syft 1.57.2), which
the check allows for.

An image's own Go binary without a version gets the image tag. Some projects put their
version only into the linker flags (Grafana does), so the binary's build info has none, and
syft reports the main module as `UNKNOWN` with a CPE whose version is `*`: every CVE the
product ever had matches (204 open findings on two Grafana tags, 102 each). syft's `from-contents` option
guessed `v3.53.4` for Grafana 13.3.1, so it stays off. Instead the agent sets version, purl
and CPE from the tag, only for the binary's main module (`syft:metadata:mainModule`) whose
last path element is the image's name (`github.com/grafana/grafana` in
`docker.io/grafana/grafana`), and only when the tag is a release number (`13.3.1`, not
`latest`); the component gets the property `vulnflow:version-from=image-tag`.

Kernels: a host project lists only the kernel that runs (`uname -r`). Kernel packages that
are installed but not booted (old ones Debian keeps, a new one waiting for a reboot),
`linux-libc-dev` and syft's `/boot/vmlinuz-*` entries are left out, because every kernel CVE
matches them. A distro's running kernel is tracked by its package; a self-built one is added
as `linux_kernel` with the NVD CPE `linux:linux_kernel:<version>`. That includes kernels
packaged with `make bindeb-pkg` (source package `linux-upstream`): all of those packages,
running or not, are left out, since no distro tracks them. Container projects carry no
kernel packages. Findings for the dropped ones close in DefectDojo with the next `dt2dojo`
re-import (`close_old_findings`).

Uploading replaces a project's components, so a project is uploaded only if everything that
makes it up worked; otherwise the agent reports `FAIL` and the previous SBOM stays. A failing
container or code project does not hold back the host project or the others; the exit code
is 1 if anything failed (visible in `systemctl status vulnflow-agent` /
`~/Library/Logs/vulnflow-agent.log`). Dependency-Track applies the tags when it creates a
project. An agent key can't change them later, so after moving a host to another group or
team, fix the tags in the DT UI (or delete the project and let the next push recreate it).

| Scan | Run on | What it lists | How it is matched |
| --- | --- | --- | --- |
| `system` | Linux | dpkg/rpm/apk packages (syft on `/`) | OSV (Debian; add `Ubuntu` to `DT_OSV_ECOSYSTEMS` if relevant) |
| `brew` | Linux, macOS | Homebrew formulae and casks (`brew info --json=v2 --installed`) | CPE only, see below |
| `languages` | any | uv tools, pipx venvs, `~/.cargo/bin`, `npm root -g` (syft) | OSV by purl (PyPI, npm) |
| `apps` | macOS | `/Applications` and `~/Applications` bundles (`Info.plist`) | CPE only, see below |
| `containers` | any with docker | running container images (syft on each image) | OSV by purl for language packages, OS packages by distro |

The server itself needs 4-8 GB of swap if it has less than 16 GB RAM, so the first imports
can't get OOM-killed (`./vulnflow.sh check` warns):

```bash
sudo fallocate -l 8G /swapfile && sudo chmod 600 /swapfile
sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```

### What to expect

- **Homebrew and apps have no package-URL type and no OSV data**, so Dependency-Track can only
  match them by CPE, and NVD's vendor name can't be derived from Homebrew metadata. The
  default guess is vendor = product, with a few built-in exceptions (curl, git, openssl,
  python, ...). Expect misses. Pin the ones you care about in `[cpe_map]` of `machines.toml`
  (`ripgrep = "burntsushi:ripgrep"`), and use OpenCVE product subscriptions for the rest:
  they work on vendor/product names and need no SBOM.
- **Homebrew patches security fixes in** with a new revision (`libssh2 1.11.1_7`), and NVD
  only knows `1.11.1`. The agent reports the version without `_N`, plus the revision and the
  advisories the installed formula's patches `resolves` (read from the Cellar's copy of the
  formula, no network) as properties; every `dt2dojo` round (`brew-backports`) marks those
  findings Not Affected. Hosts need the agent from 2026-12 or later for this.
- **Go modules carry no CPE** in Dependency-Track: the agent and vulnflow's own uploads drop
  the one syft gives them, because NVD matched it by name against other products and version
  schemes (`google:protobuf` is protobuf's C++/Java/Python code; Prometheus 3.x is Go module
  `v0.315.x`). OSV matches Go modules by package URL from the Go vulnerability database,
  which covers them (measured 2026-12-01: every NVD-only finding on a Go module was false).
- A cask also shows up as an app (two entries for the same program). Harmless, a bit noisy.
- `~/.cargo/bin` only yields components for binaries built with `cargo auditable`; for others
  syft finds nothing.
- OSV has to cover the ecosystems you use: `DT_OSV_ECOSYSTEMS` in `.env` (default
  `Debian,PyPI,crates.io`; npm is in DT's own default list, `Ubuntu` is an OSV name you can
  add) and rerun `./vulnflow.sh dt-bootstrap`. Without `crates.io`, Rust projects (from CI) show
  0 findings because nothing matches their crates: they have no CPEs for NVD.
- Findings for a fresh upload take a while; the Dependency-Track UI shows the analysis queue.
- Dependency-Track's API server is capped at 2 GB in `stacks/dependency-track/docker-compose.yml`
  (its docs suggest more for a large portfolio); with this few projects that should do, but
  it is the first thing to raise if the JVM runs out of memory.
