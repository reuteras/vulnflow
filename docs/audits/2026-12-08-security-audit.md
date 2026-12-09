# Security audit, 2026-12-08

Reviewed [`main` at `6ed9171`][commit] after the [2026-12-06 audit][previous].
The review traces data across the agent, SBOM ingestion, Dependency-Track (DT), and the
maintenance job. It also checks the webhook receiver, web login and team roles, outbound
HTTP, deployment isolation, and CI credential handling. The findings below are based on
source inspection. No production service, host, or credential was exercised.

## Findings

### 1. Medium — SBOM properties can authorize finding suppression

The Homebrew backport job uses component properties from DT as evidence that a
vulnerability was fixed. The Go reachability job uses the same trust model to determine
whether vulnerable code is present or reachable. These fields are supplied by SBOM
publishers, including CI and configured GitHub releases. The maintenance job then uses
its own analysis permission to mark a finding `NOT_AFFECTED` and suppress it. The
Homebrew job runs with maintenance enabled. Go suppression additionally requires
`VULNFLOW_GO_REACH=1` or a manual apply.

The affected scope is a project whose SBOM the publisher can control. Project ACLs help
limit that scope. A release signature authenticates the publisher and the SBOM bytes.
It provides no separate attestation that someone ran the scanner against the deployed
artifact. A publisher that compromises the inventory itself can already hide components.
This issue also lets it influence the analysis state of findings that DT still detects.

Keep these verdicts advisory. Any future automatic suppression needs independent scanner
provenance bound to the project, component version, and deployed artifact.

See [Homebrew evidence][brew], [Go evidence][go], [maintenance job][maintenance],
[GitHub releases][github], [analysis write][analysis].

### 2. Medium — A container verdict covers only one instance of a reference

The agent keeps the first running container per image reference and uses that instance
for Go reachability. Instances can have different writable layers. During a rollout,
one reference can even identify multiple image IDs, so the baseline inventory can omit
packages from one of the running images. When Go auto-triage is enabled, the verdict can
also suppress a vulnerability reachable in an omitted instance.

Merge all known running images for a project version. Issue a runtime reachability
verdict only when it covers the instances represented by that project.

See [container enumeration][containers], [inventory and reachability call][collection].

### 3. Medium — Missing evidence leaves earlier Go suppressions in effect

The agent withholds module evidence when a binary cannot be checked. For findings that
retain their component identity, the reopen path requires an explicit `symbol` verdict.
An upload that replaces the old properties with an incomplete scan can therefore leave
the earlier suppression in effect.

Retire legacy Go suppressions that still have an identifiable automated reason. If
automatic suppression returns with authenticated evidence, tie its lifetime to a
qualifying scan of the current deployment and distinguish missing evidence from a
temporary DT read failure.

See [incomplete scan handling][scan], [reopen condition][reopen].

### 4. Medium — Derived suppressions can propagate beyond the original finding

The maintenance job can carry a `NOT_AFFECTED` decision to another project version based
on the same component identity and vulnerability. It can also copy a decision to an
alias. Neither step checks whether an old Go or Homebrew reason was specific to an
earlier binary or package installation. Copied decisions have their own analysis state
and are outside the original Go step's ledger-based reopen path.

Exclude legacy SBOM-derived decisions from both propagation paths. Reopen identifiable
copies alongside original automated suppressions, preserving more recent human decisions.

See [carry-forward][carry], [alias propagation][duplicates], [Go ledger scope][reopen].

### 5. Low — The generic CI uploader exposes the upload key in process arguments

The script supplies the Dependency-Track key as a curl command-line argument. On a
shared or self-hosted runner, a process that can inspect the job's process arguments
can read it during the upload. The scope depends on the key's configured permissions
and project ACLs.

Supply the header through stdin or a private temporary file. The Forgejo workflow
already uses a private header file.

See [generic uploader][ci], [Forgejo uploader][forgejo].

### 6. Low — The webhook receiver allocates a thread before authenticating the connection

The bounded alert queue limits accepted payloads. The HTTP server creates a request
thread before reading the HTTP headers, and no global connection limit applies at this
point. A peer with access to the listener can consume receiver resources without the
webhook token. The socket idle timeout limits how long an idle read can last. In the
stock deployment the listener is available on localhost and to peers on its Docker
networks.

Limit concurrent connection handlers before creating threads. This bounds resource
use. Peers that control enough connections can still delay legitimate requests at the cap.

See [receiver admission][receiver], [OpenCVE network attachment][network].

## Other checks and limits

- Checked the previous audit's receiver health response and body cap. Queue depth still
  requires the shared token. The receiver's application queue and request body remain
  bounded. The shared HTTP client still caps response sizes and strips credential
  headers on cross-origin redirects.
- Traced signed web sessions, OIDC claim handling, POST CSRF checks, and per-team triage
  authorization in source. The web service still has a read-only DT key. The writable
  triage queue remains a documented trust boundary between the web and maintenance
  processes.
- Checked the agent's root/user split and container copy path in source. The copied
  binary is scanned on the host. Rootless archive parsing and scanning run under the
  container owner's identity.
- Reviewed the workflow triggers and explicit job permissions. GitHub reported success
  for [Tests][tests], [Linter][linter], [OSV source scan][osv], and [OSV image scan][image]
  on the reviewed commit. Those results are separate from this source review.
- Upstream application internals, live project ACLs, the production identity provider,
  runtime secrets, and load testing were outside the review. The analysis-state effects
  above follow the repository's DT calls and documented DT behavior.

[commit]: https://github.com/reuteras/vulnflow/commit/6ed91713bb5e7006f53f8e0816052f9cc09af2a5
[previous]: ./2026-12-06-security-audit.md
[brew]: https://github.com/reuteras/vulnflow/blob/6ed9171/vulnflow/brewfix.py#L84-L105
[go]: https://github.com/reuteras/vulnflow/blob/6ed9171/vulnflow/goreach.py#L166-L187
[maintenance]: https://github.com/reuteras/vulnflow/blob/6ed9171/vulnflow/jobs.py#L231-L255
[github]: https://github.com/reuteras/vulnflow/blob/6ed9171/vulnflow/github.py#L180-L214
[analysis]: https://github.com/reuteras/vulnflow/blob/6ed9171/vulnflow/triage.py#L229-L246
[containers]: https://github.com/reuteras/vulnflow/blob/6ed9171/scripts/vulnflow-agent.py#L1382-L1399
[collection]: https://github.com/reuteras/vulnflow/blob/6ed9171/scripts/vulnflow-agent.py#L1570-L1588
[scan]: https://github.com/reuteras/vulnflow/blob/6ed9171/scripts/vulnflow-agent.py#L692-L721
[reopen]: https://github.com/reuteras/vulnflow/blob/6ed9171/vulnflow/goreach.py#L208-L228
[carry]: https://github.com/reuteras/vulnflow/blob/6ed9171/vulnflow/prune.py#L218-L262
[duplicates]: https://github.com/reuteras/vulnflow/blob/6ed9171/vulnflow/duplicates.py#L185-L234
[ci]: https://github.com/reuteras/vulnflow/blob/6ed9171/scripts/ci-sbom-upload.sh#L18-L20
[forgejo]: https://github.com/reuteras/vulnflow/blob/6ed9171/deploy/forgejo/sbom.yml#L105-L110
[receiver]: https://github.com/reuteras/vulnflow/blob/6ed9171/vulnflow/receiver.py#L512-L574
[network]: https://github.com/reuteras/vulnflow/blob/6ed9171/deploy/docker-compose.glue-opencve.yml#L1-L18
[tests]: https://github.com/reuteras/vulnflow/actions/runs/48070303511
[linter]: https://github.com/reuteras/vulnflow/actions/runs/48070303728
[osv]: https://github.com/reuteras/vulnflow/actions/runs/48070304508
[image]: https://github.com/reuteras/vulnflow/actions/runs/48070303561
