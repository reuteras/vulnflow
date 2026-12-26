"""Post-quantum readiness of the crypto libraries in the SBOMs (`vulnflow pqc`, #226 step 1).

Dependency-Track already has every host's and image's packages, so this needs no new
collection: per active project, the oldest copy of each crypto library below, and whether
that version offers a post-quantum (hybrid) key exchange by default. It says what a host or
image *can* do, not what it is configured to use or which certificates it holds (that is
step 2 of #226: host crypto facts from the agent).

Only versions from the SBOMs are used. Nothing is looked up per product or project: the
rules are the table below, written by hand from each project's release notes (checked
2026-12-15 against the URLs in `source`).

A component is a library's copy when its package name (or, for Debian and Alpine, the
`upstream=` source in its purl) is one of the library's names and its purl type is an OS
package or `generic` (Homebrew and syft's binary matches). Language bindings that share a
name (`pkg:cargo/openssl`, `pkg:pypi/pyopenssl`) are not the library and are skipped. Go
counts each binary's `stdlib` (`pkg:golang/stdlib`): the TLS stack is compiled into the
binary, so the Go that built it is what matters, not a toolchain package on the host.

Host crypto facts (#226 step 2, `host_crypto`): a host with `crypto = true` in
machines.toml (a server or a client) has its agent add the sshd's settings, its host keys,
the SSH client's settings (`ssh -G`) and the certificates under `cert_dirs` to its SBOM as
`cryptographic-asset` components (scripts/vulnflow-agent.py, `add_crypto`). DT 5.2.2 drops
`cryptoProperties`, so they are read from the `vulnflow:crypto:*` properties, and only on an
agent's own host project (machines.agent_project): anyone else's are the uploader's claim.
Whether the sshd (or the SSH client: ssh -G gives its whole effective list) offers a
PQ hybrid key exchange follows from its KexAlgorithms setting, or for "default" (and the
+/-/^ forms, relative to the default) from the OpenSSH version, by the same release notes as
the OpenSSH rule below. Every certificate and host key with a classical public key (RSA, EC,
Ed25519) is quantum-vulnerable; that is the inventory, not an alarm.

DT endpoints: GET /api/v1/project/tag/{tag}, GET /api/v1/component/project/{uuid} (both
VIEW_PORTFOLIO, seen live on 5.2.2), so the glue's read-only key is enough; the facts also
read GET /api/v1/component/{uuid}/property (VIEW_PORTFOLIO; the list leaves properties out).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from fnmatch import fnmatch
from typing import Any
from urllib.parse import parse_qs, unquote

from .clients import DependencyTrack, project_label
from .config import Device, Inventory, Machines

OS_PURLS = ("pkg:deb/", "pkg:apk/", "pkg:rpm/", "pkg:alpm/", "pkg:generic/")


@dataclass(frozen=True)
class Library:
    key: str
    label: str
    names: frozenset[str]  # package names, or the source package (purl `upstream=`)
    pq_from: tuple[int, ...]  # first version with a PQ hybrid key exchange by default
    brings: str
    source: str  # release notes the rule was checked against


LIBRARIES: tuple[Library, ...] = (
    Library(
        "openssl",
        "OpenSSL",
        frozenset(
            {
                "openssl",  # Debian/Alpine/RPM tools, syft's binary match, upstream= of libssl*
                "openssl-libs",  # RPM
                "libssl3",
                "libssl3t64",
                "libcrypto3",  # Alpine
                "libssl1.1",
                "libcrypto1.1",
                "libssl1.0.0",
                "libssl1.0.2",
                "openssl@3",  # Homebrew
                "openssl@1.1",
            }
        ),
        (3, 5),
        "ML-KEM, ML-DSA, SLH-DSA; TLS offers X25519MLKEM768 and X25519 by default",
        "https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md",
    ),
    Library(
        "openssh",
        "OpenSSH",
        frozenset(
            {
                "openssh",
                "openssh-server",
                "openssh-client",
                "openssh-clients",  # RPM
                "openssh-sftp-server",
                "openssh-client-default",  # Alpine
                "openssh-server-pam",
            }
        ),
        (9, 0),
        "sntrup761x25519-sha512 by default from 9.0, mlkem768x25519-sha256 from 9.9 (the default "
        "from 10.0; 10.1 warns about a non-PQ key exchange)",
        "https://www.openssh.com/releasenotes.html",
    ),
    Library(
        "go",
        "Go (stdlib in binaries)",
        frozenset({"stdlib"}),
        (1, 24),
        "crypto/mlkem; X25519MLKEM768 by default in crypto/tls (unless GODEBUG tlsmlkem=0)",
        "https://go.dev/doc/go1.24",
    ),
)
BY_KEY = {lib.key: lib for lib in LIBRARIES}

_EPOCH = re.compile(r"^\d+:")
_NUMERIC = re.compile(r"^(\d+(?:\.\d+)*)")


def parse_version(v: str) -> tuple[int, ...] | None:
    """The upstream release as numbers: `1:10.0p1-7` -> (10, 0), `3.0.17-1~deb12u2` ->
    (3, 0, 17), `go1.24.4` -> (1, 24, 4), `1.1.1w` -> (1, 1, 1); None if there is none."""
    v = _EPOCH.sub("", v.strip()).removeprefix("go").removeprefix("v")
    m = _NUMERIC.match(v)
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def at_least(v: tuple[int, ...], floor: tuple[int, ...]) -> bool:
    n = max(len(v), len(floor))
    return v + (0,) * (n - len(v)) >= floor + (0,) * (n - len(floor))


def _purl_names(purl: str, name: str) -> set[str]:
    """The component's name, the purl's package name and its `upstream=` source, lowercased."""
    path, _, query = purl.partition("?")
    names = {name.lower(), unquote(path.rsplit("/", 1)[-1].split("@", 1)[0]).lower()}
    upstream = (parse_qs(query).get("upstream") or [""])[0]
    if upstream:
        names.add(unquote(upstream).split("@", 1)[0].lower())
    return names - {""}


def library_of(component: dict[str, Any]) -> Library | None:
    """The crypto library this component is a copy of, or None."""
    purl = str(component.get("purl") or "")
    name = str(component.get("name") or "")
    if purl.startswith("pkg:golang/stdlib@") or (purl.startswith("pkg:golang/") and name == "stdlib"):
        return BY_KEY["go"]
    if not purl.startswith(OS_PURLS):
        return None
    names = _purl_names(purl, name)
    for lib in LIBRARIES:
        if lib.key != "go" and names & lib.names:
            return lib
    return None


@dataclass
class Seen:
    """The oldest copy of one library in one project."""

    team: str
    project: str
    project_version: str
    library: str  # Library.key
    version: str  # as the SBOM has it
    ready: bool | None  # None: the version can't be read
    copies: int  # components of this library in the project

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


def project_libraries(team: str, project: str, version: str, comps: list[dict[str, Any]]) -> list[Seen]:
    """One Seen per library in the project: the oldest readable version decides (one old
    binary or package is enough to need work); unreadable only if no version is readable."""
    found: dict[str, list[str]] = {}
    for c in comps:
        lib = library_of(c)
        if lib is not None:
            found.setdefault(lib.key, []).append(str(c.get("version") or ""))
    out = []
    for key, versions in sorted(found.items()):
        parsed = [(v, p) for v in versions if (p := parse_version(v)) is not None]
        if parsed:
            raw, oldest = min(parsed, key=lambda vp: vp[1] + (0,) * (8 - len(vp[1])))
            ready: bool | None = at_least(oldest, BY_KEY[key].pq_from)
        else:
            raw, ready = sorted(versions)[0], None
        out.append(Seen(team, project, version, key, raw, ready, len(versions)))
    return out


def readiness(
    inv: Inventory,
    dt: DependencyTrack,
    team: str | None = None,
    cache: dict[str, list[dict[str, Any]]] | None = None,
) -> tuple[list[Seen], list[str]]:
    """Seen rows for the teams' active projects. A project in two teams counts for both
    (its components are fetched once, kept in `cache` for host_crypto); failures go to the
    errors and the walk carries on."""
    rows: list[Seen] = []
    errors: list[str] = []
    cache = {} if cache is None else cache
    for key, t in sorted(inv.teams.items()):
        if team and key != team:
            continue
        try:
            projects = [p for p in dt.projects_by_tag(t.dtrack_tag) if p.active]
        except Exception as e:
            errors.append(f"list DT projects for '{t.dtrack_tag}': {e}")
            continue
        for p in projects:
            if p.uuid not in cache:
                try:
                    cache[p.uuid] = dt.components(p.uuid)
                except Exception as e:
                    errors.append(f"components of {p.name}: {e}")
                    continue
            rows += project_libraries(key, p.name, p.version, cache[p.uuid])
    rows.sort(key=lambda r: (r.team, r.library, r.ready is not False, r.project, r.project_version))
    return rows, errors


def summary(rows: list[Seen]) -> list[tuple[str, str, int, int, int]]:
    """(team, library key, projects ready, not ready, version unknown), sorted."""
    counts: dict[tuple[str, str], list[int]] = {}
    for r in rows:
        c = counts.setdefault((r.team, r.library), [0, 0, 0])
        c[0 if r.ready else 1 if r.ready is False else 2] += 1
    return [(t, lib, c[0], c[1], c[2]) for (t, lib), c in sorted(counts.items())]


def needs(lib: Library) -> str:
    return ".".join(str(x) for x in lib.pq_from)


def text_lines(rows: list[Seen], everything: bool = False) -> list[str]:
    """`vulnflow pqc` output: the rules, the counts per team and library, then the projects
    below the line (all projects with `everything`)."""
    out = ["Post-quantum key exchange by default from (release notes):"]
    for lib in LIBRARIES:
        out.append(f"  {lib.label} {needs(lib)}: {lib.brings}  <{lib.source}>")
    if not rows:
        return [*out, "", "No crypto library found in the teams' active projects."]
    out += ["", f"{'team':<16} {'library':<10} {'ready':>6} {'not yet':>8} {'unknown':>8}"]
    for team, key, ok, no, unknown in summary(rows):
        out.append(f"{team:<16} {key:<10} {ok:>6} {no:>8} {unknown:>8}")
    listed = rows if everything else [r for r in rows if r.ready is not True]
    if listed:
        out += ["", "Every project:" if everything else "Not yet (oldest copy in the project):"]
        for r in listed:
            state = {True: "ready", False: f"needs {needs(BY_KEY[r.library])}", None: "unknown"}[r.ready]
            name = project_label(r.project, r.project_version)
            copies = f" ({r.copies} copies)" if r.copies > 1 else ""
            out.append(f"  {r.team:<14} {name}  {r.library} {r.version}{copies}  {state}")
    return out


# ---- host crypto facts (#226 step 2) ----------------------------------------------------
CRYPTO_PREFIX = "vulnflow:crypto:"
CRYPTO_CLASSIFIER = "CRYPTOGRAPHIC_ASSET"
# OpenSSH's PQ hybrid key exchanges by their names in KexAlgorithms; any other name with
# mlkem or sntrup in it counts too (a newer release's)
PQ_KEX_MARKERS = ("mlkem", "sntrup")
PQ_SIGNATURES = ("ML-DSA", "SLH-DSA")  # certificate keys not broken by Shor's algorithm


def pq_kex(name: str) -> bool:
    return any(m in name.lower() for m in PQ_KEX_MARKERS)


def default_pq_kex(openssh: tuple[int, ...]) -> set[str]:
    """The PQ hybrids in OpenSSH's default KexAlgorithms by release (release notes, checked
    2026-12-15): sntrup761x25519-sha512@openssh.com from 9.0, the name without @openssh.com
    and mlkem768x25519-sha256 from 9.9 (mlkem first from 10.0)."""
    out: set[str] = set()
    if at_least(openssh, (9, 0)):
        out.add("sntrup761x25519-sha512@openssh.com")
    if at_least(openssh, (9, 9)):
        out |= {"sntrup761x25519-sha512", "mlkem768x25519-sha256"}
    return out


def ssh_offers_pq(kex: str, openssh: str) -> bool | None:
    """Whether an sshd with this KexAlgorithms value offers a PQ hybrid key exchange; None
    when it depends on a default and the OpenSSH version isn't known. `+list` appends to
    the default, `^list` puts it first, `-list` removes (patterns allowed)."""
    kex = kex.strip()
    if kex and kex != "default" and kex[0] not in "+-^":
        return any(pq_kex(k) for k in kex.split(","))
    names = [k for k in kex[1:].split(",") if k] if kex[:1] in ("+", "-", "^") else []
    if kex[:1] in ("+", "^") and any(pq_kex(k) for k in names):
        return True
    version = parse_version(openssh) if openssh and openssh != "unknown" else None
    if version is None:
        return None
    default = default_pq_kex(version)
    if kex[:1] == "-":
        default = {d for d in default if not any(fnmatch(d, pat) for pat in names)}
    return bool(default)


@dataclass
class Cert:
    fingerprint: str
    algorithm: str  # RSA, EC, Ed25519, ML-DSA-65 ...
    size: str  # key size in bits, or the curve
    not_after: str  # ISO date-time, "" if unknown
    location: str

    @property
    def pq(self) -> bool:
        return self.algorithm.upper().startswith(PQ_SIGNATURES)


@dataclass
class TlsListener:
    """One TLS listener on the host's 127.0.0.1 the agent made a handshake with (tls_ports)."""

    port: str
    protocol: str
    group: str  # the negotiated key exchange group
    pq: str  # yes, no, unknown (the agent's openssl can't offer the hybrid group)

    @property
    def label(self) -> str:
        state = {"yes": "PQ hybrid", "no": "classical"}.get(self.pq, "unknown")
        return f"{self.port} {state} ({self.group or '?'}, {self.protocol})"


@dataclass
class HostCrypto:
    """One agent host project's crypto facts."""

    team: str
    project: str
    project_version: str
    sshd: bool = False  # the agent reported sshd settings
    kex: str = ""  # KexAlgorithms as reported ("default" when unset)
    source: str = ""  # sshd -T, sshd_config or unreadable
    openssh: str = ""
    ssh_pq: bool | None = None  # offers a PQ hybrid key exchange
    client: bool = False  # the agent reported the SSH client's settings (ssh -G)
    client_kex: str = ""
    client_pq: bool | None = None  # the client offers a PQ hybrid key exchange
    host_keys: list[str] = field(default_factory=list)  # "Ed25519", "RSA-3072"
    certs: list[Cert] = field(default_factory=list)
    tls: list[TlsListener] = field(default_factory=list)
    exposure: str = ""  # the host's, from machines.toml (weigh)

    @property
    def classical_kex(self) -> bool:
        """Something on the host offers only a classical key exchange (harvest now,
        decrypt later): the sshd or a TLS listener."""
        return self.ssh_pq is False or any(t.pq == "no" for t in self.tls)

    def to_json(self) -> dict[str, Any]:
        return {**asdict(self), "certs": [{**asdict(c), "pq": c.pq} for c in self.certs]}


def crypto_props(props: list[dict[str, Any]]) -> dict[str, str]:
    """The vulnflow:crypto:* properties (DT's groupName/propertyName split) by short key."""
    out: dict[str, str] = {}
    for p in props:
        group, name = str(p.get("groupName") or ""), str(p.get("propertyName") or "")
        full = f"{group}:{name}" if group else name
        if full.startswith(CRYPTO_PREFIX):
            out[full[len(CRYPTO_PREFIX) :]] = str(p.get("propertyValue") or "")
    return out


def host_facts(team: str, project: str, version: str, assets: list[dict[str, str]]) -> HostCrypto:
    """HostCrypto from the properties of the project's crypto assets."""
    h = HostCrypto(team, project, version)
    for a in assets:
        kind = a.get("kind", "")
        if kind == "ssh-server":
            h.sshd = True
            h.kex, h.source = a.get("kexalgorithms", ""), a.get("source", "")
            h.openssh = a.get("openssh", "")
            h.ssh_pq = ssh_offers_pq(h.kex, h.openssh) if h.kex else None
        elif kind == "ssh-client":
            h.client, h.client_kex = True, a.get("kexalgorithms", "")
            h.client_pq = ssh_offers_pq(h.client_kex, a.get("openssh", "")) if h.client_kex else None
        elif kind == "ssh-host-key":
            alg, size = a.get("algorithm", "?"), a.get("size", "")
            h.host_keys.append(f"{alg}-{size}" if alg == "RSA" and size else alg)
        elif kind == "certificate":
            size = a.get("curve") or a.get("size", "")
            fp, alg = a.get("fingerprint", ""), a.get("algorithm", "?")
            h.certs.append(Cert(fp, alg, size, a.get("not-after", ""), a.get("location", "")))
        elif kind == "tls-server":
            pq = a.get("pq", "")
            h.tls.append(
                TlsListener(
                    a.get("port", "?"),
                    a.get("protocol", ""),
                    a.get("group", ""),
                    pq if pq in ("yes", "no") else "unknown",
                )
            )
    h.tls.sort(key=lambda t: (len(t.port), t.port))
    h.host_keys.sort()
    h.certs.sort(key=lambda c: (c.not_after or "9999", c.location))
    return h


def host_crypto(
    inv: Inventory,
    dt: DependencyTrack,
    trusted: Callable[[str, str], bool],
    team: str | None = None,
    cache: dict[str, list[dict[str, Any]]] | None = None,
) -> tuple[list[HostCrypto], list[str]]:
    """The crypto facts of the teams' active agent host projects (host:<name>, and only the
    ones `trusted`, machines.agent_project, says are an agent's own) that have any."""
    out: list[HostCrypto] = []
    errors: list[str] = []
    cache = {} if cache is None else cache
    for key, t in sorted(inv.teams.items()):
        if team and key != team:
            continue
        try:
            projects = [p for p in dt.projects_by_tag(t.dtrack_tag) if p.active]
        except Exception as e:
            errors.append(f"list DT projects for '{t.dtrack_tag}': {e}")
            continue
        for p in projects:
            if not p.name.startswith("host:") or not trusted(p.name, p.version):
                continue
            try:
                if p.uuid not in cache:
                    cache[p.uuid] = dt.components(p.uuid)
                assets = [
                    crypto_props(dt.component_properties(str(c.get("uuid"))))
                    for c in cache[p.uuid]
                    if str(c.get("classifier") or "").upper() == CRYPTO_CLASSIFIER
                ]
            except Exception as e:
                errors.append(f"crypto facts of {p.name}: {e}")
                continue
            assets = [a for a in assets if a.get("kind")]
            if assets:
                out.append(host_facts(key, p.name, p.version, assets))
    # hosts whose sshd or SSH client offers no PQ key exchange first
    out.sort(
        key=lambda h: (
            h.team,
            h.ssh_pq is not False and h.client_pq is not False,
            h.project,
            h.project_version,
        )
    )
    return out, errors


def ssh_state(h: HostCrypto) -> str:
    if not h.sshd:
        return "no sshd reported"
    if h.source == "unreadable":
        return "sshd settings unreadable"
    where = f"{h.kex}, OpenSSH {h.openssh or '?'}"
    state = {True: "PQ hybrid offered", False: "no PQ key exchange", None: "unknown"}[h.ssh_pq]
    return f"{state} ({where})"


def client_state(h: HostCrypto) -> str:
    """The SSH client's key exchange (ssh -G gives the whole effective list)."""
    if not h.client:
        return "not reported"
    state = {True: "PQ hybrid offered", False: "no PQ key exchange", None: "unknown"}[h.client_pq]
    return f"{state} ({h.client_kex or '?'})"


def host_lines(hosts: list[HostCrypto]) -> list[str]:
    """`vulnflow pqc`'s host part: per host the sshd's key exchange, its host keys and the
    certificates' public keys (quantum-vulnerable unless ML-DSA/SLH-DSA)."""
    if not hosts:
        return ["Host crypto facts: none reported (crypto = true in machines.toml turns them on)."]
    out = ["Host crypto facts (agents with crypto = true):"]
    for h in hosts:
        exposure = f"  [{h.exposure}]" if h.exposure else ""
        out.append(f"  {h.team:<14} {project_label(h.project, h.project_version)}{exposure}")
        out.append(f"    sshd       {ssh_state(h)}")
        if h.client:
            out.append(f"    ssh client {client_state(h)}")
        for t in h.tls:
            out.append(f"    tls        {t.label}")
        if h.host_keys:
            out.append(f"    host keys  {', '.join(h.host_keys)}")
        for c in h.certs:
            pq = "PQ" if c.pq else "classical"
            expires = f", expires {c.not_after[:10]}" if c.not_after else ""
            out.append(f"    cert       {c.algorithm} {c.size} ({pq}{expires})  {c.location}")
    return out


# ---- crypto in code (#226 step 3) -------------------------------------------------------
# cdxgen's `--include-crypto` in the Forgejo workflow (deploy/forgejo/sbom.yml, CBOM=true)
# adds the algorithms the code uses as cryptographic-asset components to the project's SBOM,
# named as cdxgen names them (rsa, aes256-GCM, sha-256, hmacWithSHA256), version = OID and
# parameter set. A hint, not an inventory: cdxgen 13.12.0 found them in JS/TS sources only in our tests.
# Only names are read (no property call per component). The classification is by name:
PQ_ALGORITHMS = ("ml-kem", "mlkem", "kyber", "ml-dsa", "mldsa", "dilithium", "slh-dsa",
                 "slhdsa", "sphincs", "fn-dsa", "falcon", "sntrup", "frodo", "hqc",
                 "x-wing", "xwing", "mceliece", "ntru")  # fmt: skip
_PQ_TOKENS = {"bike", "saber", "picnic", "hss", "lms", "xmss"}  # as a word of their own
# public-key algorithms that Shor's algorithm breaks (factoring, discrete logarithms)
QUANTUM_VULNERABLE = ("rsa", "dsa", "ecdsa", "ecdh", "eddsa", "ed25519", "ed448", "x25519",
                      "x448", "curve25519", "curve448", "nistp", "secp", "prime256", "elgamal",
                      "diffie-hellman", "ffdh")  # fmt: skip
_TOKENS = re.compile(r"[a-z0-9]+")
_VULNERABLE_TOKENS = {"dh", "dhe", "ec", "ecc", "xdh", "ies", "ecies", "mqv", "ecmqv", "sm2",
                      "bls12", "bn254", "bn256", "ristretto255", "schnorr", "dstu"}  # fmt: skip
_VULNERABLE_COMPACT = ("p256", "p384", "p521", "ecpublickey", "gost3410", "gostr3410")


def algorithm_class(name: str) -> str:
    """ "pq" (a post-quantum or hybrid scheme), "vulnerable" (public-key crypto Shor's
    algorithm breaks) or "other" (symmetric ciphers, hashes, MACs, KDFs: not broken by it).
    PQ first: ml-dsa contains dsa, x25519mlkem768 contains x25519."""
    low = name.lower()
    if any(p in low for p in PQ_ALGORITHMS) or set(_TOKENS.findall(low)) & _PQ_TOKENS:
        return "pq"
    compact = "".join(_TOKENS.findall(low))  # P-256 -> p256, id-ecPublicKey -> idecpublickey
    if (
        any(v in low for v in QUANTUM_VULNERABLE)
        or set(_TOKENS.findall(low)) & _VULNERABLE_TOKENS
        or any(v in compact for v in _VULNERABLE_COMPACT)
    ):
        return "vulnerable"
    return "other"


@dataclass
class CodeCrypto:
    """The algorithms one project's SBOM lists as cryptographic assets (cdxgen)."""

    team: str
    project: str
    project_version: str
    algorithms: list[tuple[str, str, str]] = field(default_factory=list)  # name, version, class
    exposure: str = ""  # the project's, from machines.toml (weigh)

    def of(self, cls: str) -> list[str]:
        out = []
        for name, version, c in self.algorithms:
            param = version.split("-", 1)[1] if "-" in version else ""
            if c == cls:
                out.append(f"{name}-{param}" if param and not name.endswith(param) else name)
        return sorted(set(out))

    def to_json(self) -> dict[str, Any]:
        return {
            "team": self.team,
            "project": self.project,
            "project_version": self.project_version,
            "algorithms": [{"name": n, "version": v, "class": c} for n, v, c in self.algorithms],
            "exposure": self.exposure,
        }


def code_crypto(
    inv: Inventory,
    dt: DependencyTrack,
    team: str | None = None,
    cache: dict[str, list[dict[str, Any]]] | None = None,
) -> tuple[list[CodeCrypto], list[str]]:
    """The cryptographic assets of the teams' active projects other than agent host
    projects (host_crypto's) and devices (device_crypto's), from the component lists
    readiness already read."""
    out: list[CodeCrypto] = []
    errors: list[str] = []
    cache = {} if cache is None else cache
    for key, t in sorted(inv.teams.items()):
        if team and key != team:
            continue
        try:
            projects = [p for p in dt.projects_by_tag(t.dtrack_tag) if p.active]
        except Exception as e:
            errors.append(f"list DT projects for '{t.dtrack_tag}': {e}")
            continue
        for p in projects:
            if p.name.startswith(("host:", "net:")):  # host_crypto's, device_crypto's
                continue
            try:
                if p.uuid not in cache:
                    cache[p.uuid] = dt.components(p.uuid)
            except Exception as e:
                errors.append(f"components of {p.name}: {e}")
                continue
            algs = sorted(
                {
                    (
                        str(c.get("name")),
                        str(c.get("version") or ""),
                        algorithm_class(str(c.get("name"))),
                    )
                    for c in cache[p.uuid]
                    if str(c.get("classifier") or "").upper() == CRYPTO_CLASSIFIER and c.get("name")
                }
            )
            if algs:
                out.append(CodeCrypto(key, p.name, p.version, algs))
    out.sort(key=lambda c: (c.team, not c.of("vulnerable"), c.project, c.project_version))
    return out, errors


def code_lines(code: list[CodeCrypto]) -> list[str]:
    """`vulnflow pqc`'s code part: per project the algorithms by class."""
    if not code:
        return ["Crypto in code: none reported (CBOM=true in the Forgejo workflow turns it on)."]
    out = ["Crypto in code (cdxgen in CI; a hint: JS/TS sources only):"]
    for c in code:
        exposure = f"  [{c.exposure}]" if c.exposure else ""
        out.append(f"  {c.team:<14} {project_label(c.project, c.project_version)}{exposure}")
        for cls, label in (
            ("vulnerable", "quantum-vulnerable"),
            ("pq", "post-quantum"),
            ("other", "other"),
        ):
            names = c.of(cls)
            if names:
                out.append(f"    {label:<19} {', '.join(names)}")
    return out


# ---- network devices (#226 step 5) ------------------------------------------------------
# No scan: the device list's optional `crypto` column says what the device uses (its SSH or
# TLS key exchange, certificate key, IPsec group), entered by hand. Read from the list
# itself, not from DT: the list is the source, and nothing else writes it.


@dataclass
class DeviceCrypto:
    team: str
    project: str
    project_version: str
    algorithms: list[tuple[str, str, str]] = field(default_factory=list)  # use, name, class
    exposure: str = ""

    def of(self, cls: str) -> list[str]:
        return [f"{u}={a}" if u else a for u, a, c in self.algorithms if c == cls]

    def to_json(self) -> dict[str, Any]:
        return {
            "team": self.team,
            "project": self.project,
            "project_version": self.project_version,
            "algorithms": [{"use": u, "name": a, "class": c} for u, a, c in self.algorithms],
            "exposure": self.exposure,
        }


def device_crypto(devices: dict[str, Device], team: str | None = None) -> list[DeviceCrypto]:
    """The devices with a `crypto` column, quantum-vulnerable ones first."""
    out = [
        DeviceCrypto(d.team, d.project, d.version, [(u, a, algorithm_class(a)) for u, a in d.crypto])
        for d in devices.values()
        if d.crypto and (not team or d.team == team)
    ]
    out.sort(key=lambda c: (c.team, not c.of("vulnerable"), c.project))
    return out


def device_lines(devices: list[DeviceCrypto]) -> list[str]:
    """`vulnflow pqc`'s device part."""
    if not devices:
        return ["Device crypto: none listed (the `crypto` column of devices.csv, by hand)."]
    out = ["Device crypto (the device list's `crypto` column, by hand):"]
    for d in devices:
        exposure = f"  [{d.exposure}]" if d.exposure else ""
        out.append(f"  {d.team:<14} {project_label(d.project, d.project_version)}{exposure}")
        for cls, label in (
            ("vulnerable", "quantum-vulnerable"),
            ("pq", "post-quantum"),
            ("other", "other"),
        ):
            names = d.of(cls)
            if names:
                out.append(f"    {label:<19} {', '.join(names)}")
    return out


# ---- weight by exposure (#226 step 4) ---------------------------------------------------
# Key exchange first, internet-facing first: what is captured now can be decrypted later.
# The exposure is the one machines.toml (or the device list) gives the project, as for
# ranking (priority.EXPOSURE_COLUMNS: hostile-device counts as internet); none known sorts
# with internal.


def exposure_of(machines: Machines, project: str) -> str:
    """The exposure machines.toml gives a host, device or code project ("" when none)."""
    ctx = machines.projects.get(project)
    kind, _, rest = project.partition(":")
    if ctx is None and kind == "host" and rest in machines.hosts:
        ctx = machines.hosts[rest].context
    if ctx is None and kind == "net" and rest in machines.devices:
        ctx = machines.devices[rest].context
    if ctx is None and kind == "code" and rest in machines.code:
        ctx = machines.code[rest].context
    if ctx is None and project in machines.github:
        ctx = machines.github[project].context
    return ctx.exposure if ctx else ""


def exposure_rank(exposure: str) -> int:
    from .priority import EXPOSURE_COLUMNS, INTERNAL

    return EXPOSURE_COLUMNS.get(exposure, INTERNAL)


def weigh(
    machines: Machines,
    hosts: list[HostCrypto],
    code: list[CodeCrypto],
    devices: list[DeviceCrypto],
) -> None:
    """Set each item's exposure and sort: most exposed first, and within that what offers
    only a classical key exchange (hosts) or uses quantum-vulnerable algorithms first."""
    for h in hosts:
        h.exposure = exposure_of(machines, h.project)
    for c in code:
        c.exposure = exposure_of(machines, c.project)
    for d in devices:
        d.exposure = exposure_of(machines, d.project)
    hosts.sort(
        key=lambda h: (
            exposure_rank(h.exposure),
            not h.classical_kex,
            h.ssh_pq is not False and h.client_pq is not False,
            h.team,
            h.project,
        )
    )
    code.sort(key=lambda c: (exposure_rank(c.exposure), not c.of("vulnerable"), c.team, c.project))
    devices.sort(key=lambda d: (exposure_rank(d.exposure), not d.of("vulnerable"), d.team, d.project))


# ---- one shared view: report, TUI and start page ------------------------------------------
# `attention` turns the classified facts into rows "what, where, how exposed", in the order
# above. The report renders them from the live lists; the TUI and the start page from
# data/pqc.json (pqcfile.py), which holds the same lists as JSON.

ATTENTION_CLASSES = ("classical key exchange", "quantum-vulnerable", "post-quantum", "unknown")


@dataclass
class Attention:
    team: str
    project: str
    exposure: str
    kind: str  # sshd, ssh client, tls, certificate, code, device
    what: str
    state: str  # one of ATTENTION_CLASSES

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


def attention_from_json(doc: dict[str, Any], teams: set[str] | None = None) -> list[Attention]:
    """The attention rows of a pqc.json document (hosts, code, devices), for the teams."""
    out: list[Attention] = []

    def keep(team: Any) -> bool:
        return teams is None or str(team) in teams

    for h in doc.get("hosts") or []:
        if not isinstance(h, dict) or not keep(h.get("team")):
            continue
        team, proj, exp = str(h.get("team")), str(h.get("project")), str(h.get("exposure") or "")
        for kind, flag, kex in (
            ("sshd", h.get("ssh_pq"), h.get("kex")),
            ("ssh client", h.get("client_pq"), h.get("client_kex")),
        ):
            if (kind == "sshd" and h.get("sshd")) or (kind == "ssh client" and h.get("client")):
                state = {True: "post-quantum", False: "classical key exchange"}.get(
                    bool(flag), "unknown"
                )
                state = state if flag is not None else "unknown"
                out.append(Attention(team, proj, exp, kind, str(kex or "?"), state))
        for t in h.get("tls") or []:
            if isinstance(t, dict):
                pq = str(t.get("pq"))
                state = {"yes": "post-quantum", "no": "classical key exchange"}.get(pq, "unknown")
                what = f"port {t.get('port')}: {t.get('group') or '?'}"
                out.append(Attention(team, proj, exp, "tls", what, state))
        for c in h.get("certs") or []:
            if isinstance(c, dict):
                state = "post-quantum" if c.get("pq") else "quantum-vulnerable"
                what = f"{c.get('algorithm')} {c.get('size')} {c.get('location')}".strip()
                out.append(Attention(team, proj, exp, "certificate", what, state))
    for kind, key in (("code", "code"), ("device", "devices")):
        for c in doc.get(key) or []:
            if not isinstance(c, dict) or not keep(c.get("team")):
                continue
            algs = [a for a in c.get("algorithms") or [] if isinstance(a, dict)]
            for cls, state in (("vulnerable", "quantum-vulnerable"), ("pq", "post-quantum")):
                names = sorted(
                    {
                        (f"{a['use']}={a['name']}" if a.get("use") else str(a.get("name")))
                        for a in algs
                        if a.get("class") == cls
                    }
                )
                if names:
                    out.append(
                        Attention(
                            str(c.get("team")),
                            str(c.get("project")),
                            str(c.get("exposure") or ""),
                            kind,
                            ", ".join(names),
                            state,
                        )
                    )
    out.sort(
        key=lambda r: (exposure_rank(r.exposure), ATTENTION_CLASSES.index(r.state), r.team, r.project)
    )
    return out
