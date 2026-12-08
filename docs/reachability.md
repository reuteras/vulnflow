# Go reachability with govulncheck

Design note for [#211](https://github.com/reuteras/vulnflow/issues/211). Most Go
standard-library and module findings are in code a binary never calls. On 2026-12-02,
`govulncheck -mode=binary` on gosu reduced about 60 standard-library advisories per binary
to one that was reachable; 238 findings were then closed by hand with that verdict. The
work is mechanical and per binary, so vulnflow should do it.

## What govulncheck tells us

Checked with govulncheck v1.10.0 (golang.org/x/vuln, 2026-11-17) on a test binary built
with `golang.org/x/text` v0.3.0 that calls `language.Parse`:

| Level | What it means | vulnflow's analysis |
| --- | --- | --- |
| `module` | The module version is affected, but no vulnerable package is in the binary | NOT_AFFECTED, CODE_NOT_PRESENT |
| `package` | A vulnerable package is linked, but no vulnerable function is reachable | NOT_AFFECTED, CODE_NOT_REACHABLE |
| `symbol` | A vulnerable function is reachable (`language.Parse` here) | stays open |

- `-json` writes a stream of indented JSON objects: one `config` (scanner version, database
  date), an `osv` entry for every advisory of the modules in the binary (with its CVE and
  GHSA aliases), and a `finding` per affected advisory and level, whose first `trace`
  entry carries `module`, `version`, and `package` and `function` when it gets that far.
  Exit code 0 with findings.
- A binary built with `-ldflags="-s -w"` (no symbol table) gets every advisory at `symbol`
  level. Stripped binaries are therefore never closed: the safe direction.
- `-db file://<dir>` reads an unpacked copy of `https://vuln.go.dev/vulndb.zip` (3.7 MB,
  the whole database, `index/` and `ID/`) and makes no network request. The default online
  mode asks vuln.go.dev about the modules in each binary, which would show what we run,
  so vulnflow never uses it.
- A scan of the `gh` binary took well under a second and about 23 MB of memory.

## Options

1. **Agent, opt-in per host** (chosen). On a host whose `machines.toml` entry sets
   `govulncheck = "/path/to/govulncheck"`, the agent checks each Go binary its scans found
   and sends the levels as component properties. The glue's `go-reach` step lists candidates for review.
2. **Central, per binary hash.** The agent records each Go binary's sha256, and a central
   job keeps verdicts per hash, needing each binary only once. Host binaries would still
   have to be read on the host (option 1), so this saves work only at a scale with many
   identical binaries. Later, if needed.
3. **Containers only, central.** Pull each image by digest into a sandbox and run
   govulncheck there. That needs image pulls and extraction on the vulnflow server, and
   registry credentials for every image the hosts run. Not taken: containers are covered
   by option 1 on the host instead (#225, below).

Option 1 is the only one that works for binaries on hosts, needs no new service, and keeps
the binaries on the host. Only the levels and advisory ids leave the host, in the SBOM the
agent sends anyway, which already names the binaries' paths.

## How it works

Agent (`scripts/vulnflow-agent.py`), for the host project (`go_check`) and for each
container image (`container_go_check`, #225):

1. Download `vulndb.zip` at most once a day into `~/.cache/vulnflow-agent/` (the unit's
   `ProtectSystem=full` makes `/etc` read-only). Only `index/*.json` and `ID/GO-*.json`
   entries are unpacked, so nothing can land outside the directory; size is capped. A
   failed download keeps yesterday's copy.
2. Run `govulncheck -mode=binary -json -db file://…` on every Go binary in the scan
   results (syft's `syft:location:*:path` of `pkg:golang` components), before the merge.
3. Per module and version: the highest level over all binaries that carry it. A module is
   left without properties if any of its binaries could not be checked: partial results cannot establish reachability for the whole module.
4. Properties on the merged component: `vulnflow:govulncheck:scanned` (scanner version and
   database date) and per advisory `vulnflow:govulncheck:<GO-id>` =
   `"<level> <function|package|module> <aliases>"`.

Container inventory merges all distinct image IDs behind the same project and version.
The runtime reachability check requires one identified running instance and a complete
runtime listing. For that instance, the agent copies out the Go binaries Syft found in the
image and checks them as above. The agent runs the scanner on the host.

- `docker cp -L <container>:<path> -` (podman's `cp`, which has no `-L`, alike; a symlink
  it sends counts as not scanned) writes a tar to a file of the agent's. The agent reads the data of its one regular file into a private directory
  (mode 711, files 644); names in the tar are never used as paths. A binary over 512 MB,
  or a tar that isn't exactly one file, counts as not scanned.
- A path the container added or deleted at runtime (`docker diff`) is not the binary syft
  saw in the image: not scanned, so its modules get no properties. A changed path (`C`) is
  checked, but its result counts only when govulncheck's build info (the Go version and
  every module with its version) is exactly what syft recorded for that path in the image.
  `C` also covers a change of owner or mode only: forgejo's startup runs
  `chown -R` on `/app/gitea`.
- In the root instance (`containers_as = "root"`) govulncheck never runs as root: as
  `nobody` when root can trust the binary (root owns it and every directory above it), else
  as the user who owns it (who could replace it anyway). A root-owned binary others can
  write is refused. Root's database is in `/var/cache/vulnflow-agent` (readable by that user;
  root's home is not).
- Rootless podman containers (root instance only): root never parses what a user made
  (as `scan_image` for the image itself), so `podman diff` and `cp`, reading the tar (this
  script with `--extract-one`, under root's own python) and govulncheck all run as the
  container's user. Root creates the tar in its own directory (`O_EXCL|O_NOFOLLOW`) and
  hands it over by descriptor; the copy goes into a directory of the user's inside it.
  govulncheck must be root's own here, so a user can't change the verdicts.

The `go-reach` command matches open Go findings by advisory ID and alias, and lists
module- and package-level claims as review candidates. The properties come from uploaded
SBOMs. Verify the claim against the deployed artifact before recording a triage decision.
The command uses the read-only Dependency-Track key. With `VULNFLOW_GO_REACH=1`, the
`dt2dojo` job also lists those candidates.

On upgrade, `prune` reopens identifiable legacy Go reachability and Homebrew backport
suppressions on active team projects, including identifiable copies. Preview with
`python3 -m vulnflow prune`. Projects that are inactive are reviewed when they are
reactivated. If an old analysis no longer carries an identifiable generated reason,
review it in Dependency-Track against `data/ignored.jsonl`.

## Turning it on

1. Install a pinned govulncheck on the host (configuration management, e.g.
   `GOBIN=/usr/local/bin go install golang.org/x/vuln/cmd/govulncheck@v1.10.0`), owned by root.
2. Add `govulncheck = "/usr/local/bin/govulncheck"` to the host (or group) in
   `machines.toml`, and redeploy its agent config (`vulnflow agent-bundle`). With the
   containers scan the setting goes into the config of whichever instance scans the
   containers (`config-root.json` for `containers_as = "root"`).
3. After the agent's next run, use `python3 -m vulnflow go-reach` to list review candidates.
   Set `VULNFLOW_GO_REACH=1` in `.env` to include them in each `dt2dojo` round.

## Open points

- A symbol that is reachable only with input the image controls (gosu's `LookPath`) stays
  open. Saying so needs a person; a triage rule can carry that decision.
- Advisories govulncheck doesn't list for a module version (its ranges say the version is
  not affected) are left alone here; #210's unmapped-Go check covers the known case.
- A cache per binary hash (option 2) is a later step; the same image on several hosts is
  checked on each.
