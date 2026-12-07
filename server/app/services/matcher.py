"""CPE matcher: which CVEs affect which installed packages?

The hard problem of this whole product. NVD describes affected software as
(vendor, product, version-range); a machine reports package names like
"libssl3t64 3.0.13-0ubuntu3.4". Bridging the two takes three steps:

  1. candidates_for(): guess the NVD product name(s) for a package
     (source package first, then cleaned-up variants, plus a starter alias table).
  2. look those product names up in cpe_matches (done by the caller, in SQL).
  3. match_all(): keep rows whose version range contains the installed version.

Known limits, stated plainly:
  * Distros backport security fixes without changing the upstream version, so
    a distro package can be reported as vulnerable when it is already patched.
    Users can mark such findings "false_positive". A proper fix (importing
    Debian/Ubuntu/Red Hat advisory data) is a planned improvement.
  * Windows/registry names are matched heuristically and will miss a lot.
  * NVD "running on" conditions (CPE AND-nodes) are ignored: we match on the
    vulnerable product only.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from uuid import UUID

from app.services.versions import compare_versions, upstream_version, version_in_range

# Product names too generic to match without a vendor: they exist in NVD for
# unrelated vendors and would flood users with false findings.
GENERIC_PRODUCTS = {
    "core", "server", "client", "common", "base", "data", "tools", "utils", "util", "lib",
    "libs", "bin", "dev", "doc", "docs", "app", "web", "api", "sdk", "runtime", "agent", "gui",
    "cli", "shell", "mail", "net", "ssl", "time", "test", "tests", "config", "setup", "update",
    "updater", "service", "services", "manager", "system", "kernel", "driver", "drivers",
    "python", "java", "node", "ruby", "perl", "linux", "windows", "microsoft", "google",
}  # fmt: skip

# Packages we ignore entirely (not real software, or unmatchable).
IGNORED_NAMES = {"microsoft-windows"}

# Starter alias table: package/source name -> (NVD vendor, NVD product).
# Aliases are STRICT (vendor must match). Extend as you find misses.
ALIASES: dict[str, list[tuple[str, str]]] = {
    "openssl": [("openssl", "openssl")],
    "openssh": [("openbsd", "openssh")],
    "apache2": [("apache", "http_server")],
    "httpd": [("apache", "http_server")],
    "nginx": [("f5", "nginx"), ("nginx", "nginx")],
    "curl": [("haxx", "curl"), ("curl", "curl")],
    "libcurl": [("haxx", "libcurl"), ("curl", "libcurl")],
    "sudo": [("sudo_project", "sudo"), ("todd_miller", "sudo")],
    "bash": [("gnu", "bash")],
    "glibc": [("gnu", "glibc")],
    "wget": [("gnu", "wget")],
    "tar": [("gnu", "tar")],
    "gzip": [("gnu", "gzip")],
    "zlib": [("zlib", "zlib")],
    "python3": [("python", "python")],
    "python": [("python", "python")],
    "postgresql": [("postgresql", "postgresql")],
    "mysql": [("oracle", "mysql")],
    "mysql-server": [("oracle", "mysql")],
    "mariadb": [("mariadb", "mariadb")],
    "git": [("git-scm", "git")],
    "vim": [("vim", "vim")],
    "log4j": [("apache", "log4j")],
    "log4j-core": [("apache", "log4j")],
    "bind9": [("isc", "bind")],
    "samba": [("samba", "samba")],
    "exim4": [("exim", "exim")],
    "sqlite3": [("sqlite", "sqlite")],
    "libsqlite3-0": [("sqlite", "sqlite")],
    "libxml2": [("xmlsoft", "libxml2")],
    "libpng": [("libpng", "libpng")],
    "php": [("php", "php")],
    "openldap": [("openldap", "openldap")],
    "systemd": [("systemd_project", "systemd")],
    "polkit": [("polkit_project", "polkit"), ("freedesktop", "polkit")],
    "nodejs": [("nodejs", "node.js")],
    "linux_kernel": [("linux", "linux_kernel")],
}

_SUFFIXES = ("-dev", "-bin", "-common", "-data", "-doc", "-docs", "-utils", "-tools", "-libs")
_PREFIXES = ("python3-", "python-", "php-", "node-", "ruby-", "golang-")
_TRAILING_VERSION = re.compile(r"[-_]?\d+(?:\.\d+)*[a-z]?$")
_VENDOR_NOISE = {"inc", "llc", "ltd", "corp", "corporation", "co", "gmbh", "foundation", "the"}
_NAME_NOISE = {"x64", "x86", "64-bit", "32-bit", "edition", "version", "update"}


@dataclass(frozen=True)
class PackageRef:
    id: UUID
    name: str
    version: str
    install_source: str
    vendor: str | None = None
    source_package: str | None = None
    source_version: str | None = None  # the source package's version, when the binary's differs

    @property
    def effective_version(self) -> str:
        """The version CVEs are about: the source's, else the package's own."""
        return self.source_version or self.version


@dataclass(frozen=True)
class Candidate:
    vendor: str | None  # None = any vendor
    product: str


@dataclass(frozen=True)
class CpeRow:
    cve_id: str
    vendor: str
    product: str
    version: str
    start_including: str | None
    start_excluding: str | None
    end_including: str | None
    end_excluding: str | None


def _name_variants(raw: str) -> list[str]:
    base = raw.strip().lower()
    if not base:
        return []
    out: list[str] = [base]
    for prefix in _PREFIXES:
        if base.startswith(prefix):
            out.append(base[len(prefix) :])
    for item in list(out):
        for suffix in _SUFFIXES:
            if item.endswith(suffix):
                out.append(item[: -len(suffix)])
        stripped = _TRAILING_VERSION.sub("", item)
        if stripped and stripped != item:
            out.append(stripped)
    for item in list(out):
        out.append(item.replace("-", "_"))
        out.append(item.replace("_", "-"))
        out.append(item.replace(" ", "_"))
    seen: set[str] = set()
    result = []
    for v in out:
        if v and v not in seen:
            seen.add(v)
            result.append(v)
    return result


def _vendor_tokens(vendor: str | None) -> set[str]:
    if not vendor:
        return set()
    return {t for t in re.findall(r"[a-z0-9]+", vendor.lower()) if t not in _VENDOR_NOISE}


def _registry_variants(name: str, vendor: str | None) -> list[str]:
    """Windows 'Mozilla Firefox (x64 en-US)' -> ['mozilla_firefox', 'firefox']."""
    text = re.sub(r"\(.*?\)|\[.*?\]", " ", name.lower())
    words = [
        w
        for w in re.findall(r"[a-z0-9+#.\-]+", text)
        if not re.fullmatch(r"v?\d+(?:\.\d+)*", w) and w not in _NAME_NOISE
    ]
    if not words:
        return []
    out = ["_".join(words)]
    vendor_tokens = _vendor_tokens(vendor)
    trimmed = [w for w in words if w not in vendor_tokens]
    if trimmed and trimmed != words:
        out.append("_".join(trimmed))
    elif len(words) > 1:
        out.append("_".join(words[1:]))
    return out


def candidates_for(pkg: PackageRef) -> list[Candidate]:
    """Guess the NVD (vendor, product) names this package could be known by."""
    if pkg.name.lower() in IGNORED_NAMES:
        return []

    names: list[str] = []
    for raw in (pkg.source_package, pkg.name):  # source package first
        if not raw:
            continue
        if pkg.install_source in ("wmi", "registry", "app"):
            names.extend(_registry_variants(raw, pkg.vendor))
        else:
            names.extend(_name_variants(raw))
            if pkg.install_source == "brew" and "@" in raw:  # Homebrew's versioned formulae: openssl@3, python@3.12
                names.extend(_name_variants(re.sub(r"@[\d.]+$", "", raw)))

    candidates: list[Candidate] = []
    seen: set[tuple[str | None, str]] = set()

    def add(vendor: str | None, product: str) -> None:
        key = (vendor, product)
        if key not in seen:
            seen.add(key)
            candidates.append(Candidate(vendor, product))

    for n in names:  # aliases first (strict vendor)
        for vendor, product in ALIASES.get(n, []):
            add(vendor, product)
    for n in names:
        if len(n) >= 3 and n not in GENERIC_PRODUCTS:
            add(None, n)
    return candidates


def source_name(pkg: PackageRef) -> str:
    """The upstream source a distro package was built from (its own name if it has none)."""
    return (pkg.source_package or pkg.name).lower()


def group_by_source(packages: Iterable[PackageRef]) -> list[PackageRef]:
    """Collapse sibling binary packages into one representative per source package.

    Debian/Ubuntu/RPM split one upstream project into many packages (libavcodec62,
    libavformat62, ... all come from "ffmpeg"). CVEs are about the project, so
    matching each sibling separately reports the same CVE a dozen times. Siblings
    are grouped by (source, upstream version): two versions of the same source
    installed side by side stay separate, as they should.
    Non-distro packages (pip, npm, Windows, kernel) pass through unchanged.
    """
    groups: dict[tuple[str, str, str], list[PackageRef]] = {}
    out: list[PackageRef] = []
    for p in packages:
        if p.install_source in ("dpkg", "rpm"):
            key = (p.install_source, source_name(p), upstream_version(p.effective_version, p.install_source))
            groups.setdefault(key, []).append(p)
        else:
            out.append(p)
    for (_, src, _), members in groups.items():
        # The package named like the source is the clearest representative; otherwise the first by name.
        members.sort(key=lambda m: (m.name.lower() != src, m.name))
        out.append(members[0])
    return out


def candidate_products(packages: Iterable[PackageRef]) -> set[str]:
    """Every product name to look up in cpe_matches (one SQL query for a whole machine)."""
    return {c.product for p in packages for c in candidates_for(p)}


def row_matches(row: CpeRow, installed: str) -> bool:
    """Is the installed (upstream) version inside this CPE row's affected range?"""
    if row.version == "-":
        return False
    if row.version != "*":
        return compare_versions(installed, row.version) == 0
    return version_in_range(
        installed,
        row.start_including,
        row.start_excluding,
        row.end_including,
        row.end_excluding,
    )


def _matching_rows(pkg: PackageRef, rows_by_product: dict[str, list[CpeRow]], installed: str):
    """Every CPE row whose product the package could be and whose range contains the installed version."""
    for cand in candidates_for(pkg):
        for row in rows_by_product.get(cand.product, ()):
            if cand.vendor is not None and row.vendor != cand.vendor:
                continue
            if row_matches(row, installed):
                yield row


def match_package(pkg: PackageRef, rows_by_product: dict[str, list[CpeRow]]) -> set[str]:
    installed = upstream_version(pkg.effective_version, pkg.install_source)
    if not installed:
        return set()
    return {row.cve_id for row in _matching_rows(pkg, rows_by_product, installed)}


def upstream_fixes(
    pkg: PackageRef, rows_by_product: dict[str, list[CpeRow]], cve_ids: Iterable[str]
) -> dict[str, str]:
    """CVE id -> the first upstream version outside every affected range that matched this package.

    NVD writes "affects X before 3.0.14" as version_end_excluding = 3.0.14, so that is the fix.
    A CVE can match several ranges (one per release branch, or per vendor name); the installed
    version sits in each of them, and only a version past the LAST end clears them all, so the
    highest end wins. If any matching range has no "before X" end (an exact version, or "up to and
    including"), we cannot name a fixed version and return nothing for that CVE.
    """
    installed = upstream_version(pkg.effective_version, pkg.install_source)
    wanted = set(cve_ids)
    if not installed or not wanted:
        return {}
    best: dict[str, str] = {}
    unknown: set[str] = set()
    for row in _matching_rows(pkg, rows_by_product, installed):
        if row.cve_id not in wanted:
            continue
        end = row.end_excluding
        if not end:
            unknown.add(row.cve_id)
        elif row.cve_id not in best or compare_versions(end, best[row.cve_id]) > 0:
            best[row.cve_id] = end
    return {cve: v for cve, v in best.items() if cve not in unknown}


def match_all(
    packages: Iterable[PackageRef], rows_by_product: dict[str, list[CpeRow]]
) -> dict[UUID, set[str]]:
    """package id -> set of CVE ids (only packages with at least one match)."""
    result: dict[UUID, set[str]] = {}
    for pkg in packages:
        found = match_package(pkg, rows_by_product)
        if found:
            result[pkg.id] = found
    return result
