"""Links to where a component is made, from what vulnflow already has.

A fix on the start page says what to change; checking for a newer release means finding
the project's page. Everything here is a string mapping, done offline: nothing is fetched,
so no request tells an outside site what the hosts run (the person who taps a link asks
that one site, which is their call). The sources:

- a component's package URL: the distribution's or registry's page, and a Go module's
  repository when its path is one (github.com/owner/repo/...);
- a container project's image name (`container:ghcr.io/o/app`): the registry's page;
- the image's own OCI labels (`org.opencontainers.image.source`, `.url`), which the agent
  copies from syft's SBOM metadata into its `vulnflow-image` data component. Labels are
  written by whoever built the image: only absolute http(s) URLs are kept, and the page
  shows them as links, never as markup;
- an advisory id: osv.dev, or Debian's security tracker for DEBIAN-CVE-*.

Links are (label, url) pairs, label first so a page can say what the link is.
"""

from __future__ import annotations

from urllib.parse import parse_qs, quote, unquote, urlsplit

Link = tuple[str, str]

IMAGE_COMPONENT = "vulnflow-image"  # the agent's data component with the image's labels
IMAGE_SOURCE = "vulnflow:image:source"  # org.opencontainers.image.source
IMAGE_URL = "vulnflow:image:url"  # org.opencontainers.image.url
URL_MAX = 500  # a label longer than this is not a link we show

# Go module hosts whose first two path elements after the host are the repository
_GO_REPO_HOSTS = ("github.com", "gitlab.com", "codeberg.org", "bitbucket.org", "git.sr.ht")


def _q(s: str) -> str:
    return quote(s, safe="")


def safe_url(url: str) -> str:
    """`url` when it is an absolute http(s) URL without spaces or credentials, else ""."""
    url = url.strip()
    if not url or len(url) > URL_MAX or any(c.isspace() for c in url):
        return ""
    try:
        u = urlsplit(url)
    except ValueError:
        return ""
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
        return ""
    return url


def parse_purl(purl: str) -> tuple[str, list[str], dict[str, str]]:
    """(type, [namespace parts..., name], qualifiers); ("", [], {}) when it isn't a purl."""
    if not purl.startswith("pkg:"):
        return "", [], {}
    body, _, qual = purl[4:].split("#", 1)[0].partition("?")
    at = body.rfind("@")
    if at > body.rfind("/"):
        body = body[:at]
    ptype, _, path = body.partition("/")
    parts = [unquote(p) for p in path.split("/") if p]
    quals = {k: v[0] for k, v in parse_qs(qual).items() if v}
    return ptype.lower(), parts, quals


def go_repo(module: str) -> str:
    """The repository of a Go module on a known forge: github.com/o/r/v2/x -> https://github.com/o/r."""
    parts = module.split("/")
    if len(parts) >= 3 and parts[0] in _GO_REPO_HOSTS:
        return f"https://{parts[0]}/{_q(parts[1])}/{_q(parts[2])}"
    if parts[0] == "golang.org" and len(parts) >= 3 and parts[1] == "x":
        return f"https://github.com/golang/{_q(parts[2])}"  # the mirror where releases are tagged
    return ""


def purl_links(purl: str) -> list[Link]:
    """Where the component of this package URL is published; [] when the type is unknown."""
    ptype, parts, quals = parse_purl(purl)
    if not parts:
        return []
    name, ns = parts[-1], parts[:-1]
    full = "/".join(parts)
    if ptype == "deb":
        source = unquote(quals.get("upstream", "")).split("@", 1)[0] or name
        if ns[:1] == ["debian"]:
            return [("Debian tracker", f"https://tracker.debian.org/pkg/{_q(source)}")]
        if ns[:1] == ["ubuntu"]:
            return [("Launchpad", f"https://launchpad.net/ubuntu/+source/{_q(source)}")]
        return []
    if ptype == "golang":
        if full == "stdlib":
            return [("Go releases", "https://go.dev/doc/devel/release")]
        out: list[Link] = []
        repo = go_repo(full)
        if repo:
            out.append(("repository", repo))
        out.append(("pkg.go.dev", f"https://pkg.go.dev/{quote(full, safe='/')}"))
        return out
    if ptype == "github" and len(parts) >= 2:
        return [("repository", f"https://github.com/{_q(parts[0])}/{_q(parts[1])}")]
    if ptype == "pypi":
        return [("PyPI", f"https://pypi.org/project/{_q(name)}/")]
    if ptype == "npm":
        return [("npm", f"https://www.npmjs.com/package/{quote(full, safe='/@')}")]
    if ptype == "cargo":
        return [("crates.io", f"https://crates.io/crates/{_q(name)}")]
    if ptype == "gem":
        return [("RubyGems", f"https://rubygems.org/gems/{_q(name)}")]
    if ptype == "maven" and ns:
        return [
            ("Maven Central", f"https://central.sonatype.com/artifact/{_q('.'.join(ns))}/{_q(name)}")
        ]
    if ptype == "nuget":
        return [("NuGet", f"https://www.nuget.org/packages/{_q(name)}")]
    if ptype == "composer" and ns:
        return [("Packagist", f"https://packagist.org/packages/{_q(ns[0])}/{_q(name)}")]
    if ptype == "brew":
        return [("Homebrew", f"https://formulae.brew.sh/formula/{_q(name)}")]
    if ptype == "apk" and ns[:1] == ["alpine"]:
        return [("Alpine packages", f"https://pkgs.alpinelinux.org/packages?name={_q(name)}")]
    if ptype == "rpm" and ns[:1] == ["fedora"]:
        return [("Fedora packages", f"https://packages.fedoraproject.org/pkgs/{_q(name)}/")]
    return []


def image_links(image: str) -> list[Link]:
    """The registry's page of an image name (`ghcr.io/o/app`, `grafana/grafana`, `nginx`)."""
    parts = [p for p in image.split("/") if p]
    if not parts:
        return []
    first = parts[0]
    registry = first if len(parts) > 1 and ("." in first or ":" in first or first == "localhost") else ""
    path = parts[1:] if registry else parts
    if registry in ("", "docker.io", "index.docker.io", "registry-1.docker.io"):
        if path[:1] == ["library"]:
            path = path[1:]
        if len(path) == 1:
            return [("Docker Hub", f"https://hub.docker.com/_/{_q(path[0])}")]
        if len(path) == 2:
            return [("Docker Hub", f"https://hub.docker.com/r/{_q(path[0])}/{_q(path[1])}")]
        return []
    if registry == "quay.io" and len(path) == 2:
        return [("Quay", f"https://quay.io/repository/{_q(path[0])}/{_q(path[1])}")]
    if registry == "ghcr.io" and len(path) >= 2:
        # the package's own page needs its repository, which only the source label knows
        return [("GitHub", f"https://github.com/{_q(path[0])}")]
    return []


def label_links(source: str, url: str) -> list[Link]:
    """The image's OCI source and url labels, when they are http(s) URLs."""
    out: list[Link] = []
    s, u = safe_url(source), safe_url(url)
    if s:
        out.append(("source", s))
    if u and u != s:
        out.append(("homepage", u))
    return out


def advisory_link(vuln_id: str) -> Link | None:
    """The advisory's public record: osv.dev for CVE/GHSA/GO/PYSEC/..., Debian's tracker for
    DEBIAN-CVE-*; None for an id neither knows (NVD's own ids are CVEs)."""
    vid = vuln_id.strip()
    up = vid.upper()
    if up.startswith("DEBIAN-CVE-"):
        return ("Debian security tracker", f"https://security-tracker.debian.org/tracker/{_q(vid[7:])}")
    if up.startswith(("CVE-", "GHSA-", "GO-", "PYSEC-", "RUSTSEC-", "OSV-", "GSD-", "MAL-")):
        return ("osv.dev", f"https://osv.dev/vulnerability/{_q(vid)}")
    return None


def dedupe(links: list[Link], limit: int = 6) -> list[Link]:
    """The first of each URL, at most `limit`."""
    seen: set[str] = set()
    out: list[Link] = []
    for label, url in links:
        if url and url not in seen:
            seen.add(url)
            out.append((label, url))
    return out[:limit]
