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
   and sends the levels as component properties. The glue's `go-reach` step turns them into
   analyses.
2. **Central, per binary hash.** The agent records each Go binary's sha256, and a central
   job keeps verdicts per hash, needing each binary only once. Host binaries would still
   have to be read on the host (option 1), so this saves work only at a scale with many
   identical binaries. Later, if needed.
3. **Containers only, central.** Pull each image by digest into a sandbox and run
   govulncheck there. That needs image pulls and extraction on the vulnflow server; it is
   the natural next step for `container:` projects, which option 1 doesn't cover.

Option 1 is the only one that works for binaries on hosts, needs no new service, and keeps
the binaries on the host. Only the levels and advisory ids leave the host, in the SBOM the
agent sends anyway, which already names the binaries' paths.

## How it works

Agent (`scripts/vulnflow-agent.py`, `go_check`), host project only, never in the root
instance:

1. Download `vulndb.zip` at most once a day into `~/.cache/vulnflow-agent/` (the unit's
   `ProtectSystem=full` makes `/etc` read-only). Only `index/*.json` and `ID/GO-*.json`
   entries are unpacked, so nothing can land outside the directory; size is capped. A
   failed download keeps yesterday's copy.
2. Run `govulncheck -mode=binary -json -db file://…` on every Go binary in the scan
   results (syft's `syft:location:*:path` of `pkg:golang` components), before the merge.
3. Per module and version: the highest level over all binaries that carry it. A module is
   left without properties if any of its binaries could not be checked: only a complete
   answer may close a finding.
4. Properties on the merged component: `vulnflow:govulncheck:scanned` (scanner version and
   database date) and per advisory `vulnflow:govulncheck:<GO-id>` =
   `"<level> <function|package|module> <aliases>"`.

Glue (`vulnflow/goreach.py`, `go-reach`, every `dt2dojo` round after `brew-backports`,
maintenance key, only with `VULNFLOW_GO_REACH=1`):

- Open findings on `pkg:golang` components whose id, or a DT alias of it, is the advisory
  or one of its aliases: `module` and `package` are written through `triage.apply_ignores`
  (same ledger as `ignore`, comment `govulncheck <version> db <date>: …`). Findings
  somebody else triaged are left alone. KEV findings are closed too: "not in the binary"
  is a fact, not a judgement.
- A finding this step closed is opened again (`apply_reverts`, only if nobody changed it
  since) when a newer upload says `symbol` for it: a rebuilt binary that now calls the
  function. Dependency-Track 5.2.2 replaces a component's properties on every upload
  (`ImportBomActivity` → `synchronizeComponentProperties`), so the new level is there.

## Turning it on

1. Install a pinned govulncheck on the host (configuration management, e.g.
   `GOBIN=/usr/local/bin go install golang.org/x/vuln/cmd/govulncheck@v1.10.0`), owned by root.
2. Add `govulncheck = "/usr/local/bin/govulncheck"` to the host (or group) in
   `machines.toml`, and redeploy its agent config (`vulnflow agent-bundle`).
3. After the agent's next run, `python3 -m vulnflow go-reach` shows what it would close;
   `VULNFLOW_GO_REACH=1` in `.env` makes every `dt2dojo` round do it.

## Open points

- A symbol that is reachable only with input the image controls (gosu's `LookPath`) stays
  open. Saying so needs a person; a triage rule can carry that decision.
- Advisories govulncheck doesn't list for a module version (its ranges say the version is
  not affected) are left alone here; #210's unmapped-Go check covers the known case.
- Container images (option 3) and a cache per binary hash (option 2) are later steps.
