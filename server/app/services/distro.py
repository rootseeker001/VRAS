"""Distro fix data: is a finding already patched in the machine's own release?

NVD says "OpenSSL before 3.0.14 is vulnerable". Ubuntu 22.04 ships 3.0.2 with the
fix backported, so the installed version number is below 3.0.14 and NVD-only
matching reports a vulnerability that does not exist. The distro security trackers
record the exact package version that fixed each CVE in each release; comparing
against that removes those false positives.

Rules (deliberately conservative: when unsure, keep the finding):
  * Only dpkg packages on a recognised Debian-family release, and rpm packages on a recognised Red Hat family
    release (RHEL, AlmaLinux, Rocky Linux, CentOS Stream; fix data from the AlmaLinux and Rocky errata), are checked.
  * A finding is dropped only if the tracker explicitly says "fixed in version F"
    (installed >= F) or "never affected" (F = "0") for THIS release.
  * No tracker entry, an unfixed entry, or an unknown release -> the finding stays.
"""

import functools
import re
from dataclasses import dataclass

from app.services.versions import distro_compare

DEBIAN_CODENAMES = {
    "10": "buster",
    "11": "bullseye",
    "12": "bookworm",
    "13": "trixie",
    "14": "forky",
    "15": "duke",
}
_KNOWN_CODENAMES = set(DEBIAN_CODENAMES.values()) | {"sid"}
# Kali (and Debian testing/unstable) track the newest data: check sid first, then newer stable releases.
ROLLING_RELEASES = ("sid", "forky", "trixie")


_RHEL_FAMILY = re.compile(r"(?:rocky|alma ?linux|red hat enterprise linux|rhel|centos)[^\d]*(\d+)")


@dataclass(frozen=True)
class Distro:
    id: str  # key used in the distro_fixes table: "debian" | "ubuntu" | "rhel"
    releases: tuple[str, ...]  # release keys to look up, most specific first
    family: str = "dpkg"  # the install_source of the packages this distro's data describes: "dpkg" | "rpm"


def parse_distro(os_version: str | None) -> Distro | None:
    """Work out the distro from the agent's /etc/os-release PRETTY_NAME, or None if unsupported.

    "Ubuntu 22.04.3 LTS" -> ubuntu 22.04     "Debian GNU/Linux 12 (bookworm)" -> debian bookworm
    "Kali GNU/Linux Rolling" -> debian sid   "Raspbian GNU/Linux 12 (bookworm)" -> debian bookworm
    """
    if not os_version:
        return None
    s = os_version.lower()
    m = _RHEL_FAMILY.search(s)
    if m:  # "Rocky Linux 9.4 (Blue Onyx)", "Red Hat Enterprise Linux 9.4 (Plow)", "CentOS Stream 9"
        return Distro("rhel", (m.group(1),), "rpm")
    if "ubuntu" in s:
        m = re.search(r"\b(\d{2}\.\d{2})", s)
        return Distro("ubuntu", (m.group(1),)) if m else None
    if "kali" in s:
        return Distro("debian", ROLLING_RELEASES)
    if "debian" in s or "raspbian" in s or "raspberry pi os" in s:
        m = re.search(r"\((\w+)\)", s)
        if m and m.group(1) in _KNOWN_CODENAMES:
            return Distro("debian", (m.group(1),))
        for token in re.findall(r"[a-z]+", s):
            if token in _KNOWN_CODENAMES:  # "debian gnu/linux forky/sid"
                return Distro("debian", (token,))
        m = re.search(r"\b(\d{2})\b", s)
        if m and m.group(1) in DEBIAN_CODENAMES:
            return Distro("debian", (DEBIAN_CODENAMES[m.group(1)],))
    return None


def parse_fixes(fixes: str) -> dict[str, str]:
    """'bookworm=1.2-3|trixie=0' -> {'bookworm': '1.2-3', 'trixie': '0'}"""
    out: dict[str, str] = {}
    for part in fixes.split("|"):
        release, sep, version = part.partition("=")
        if sep and release and version:
            out[release] = version
    return out


def _stream(version: str) -> str:
    """The leading version number ("20" of 20.5.0-1.module+el8): which line of a package a version belongs to."""
    found = re.findall(r"\d+", version.split(":", 1)[-1].split("-", 1)[0])
    return found[0] if found else ""


def _usable(installed: str | None, raw: str, family: str) -> list[str]:
    """The fixed versions to compare with. A CVE can be fixed once per module stream (nodejs 18 and nodejs 20). A
    machine is only compared with the fixes whose leading version number matches its own, so the nodejs 18 fix
    never clears a nodejs 20 machine. With several fixes in one line the highest counts: a machine is patched only
    when it has reached it (a rare false alarm for an older stream, never a missed one)."""
    if family != "rpm":
        return [raw]
    versions = [v for v in raw.split(";") if v]
    if installed is None:
        return versions
    key = _stream(installed)
    return [v for v in versions if _stream(v) == key]


def is_fixed(installed: str, fixes: str, releases: tuple[str, ...], family: str = "dpkg") -> bool:
    """True if the tracker says this installed version is patched (or was never affected)."""
    by_release = parse_fixes(fixes)
    compare = distro_compare(family)
    for release in releases:
        fixed = by_release.get(release)
        if fixed is None:
            continue
        if fixed == "0":
            return True
        usable = _usable(installed, fixed, family)
        if not usable:
            return False
        if family != "rpm":
            return compare(installed, usable[0]) >= 0
        return compare(installed, max(usable, key=functools.cmp_to_key(compare))) >= 0
    return False


def fixed_version(
    fixes: str, releases: tuple[str, ...], installed: str | None = None, family: str = "dpkg"
) -> str | None:
    """The package version this release fixed the CVE in, or None (not fixed yet, never affected, or no fix for
    the stream the machine is on)."""
    by_release = parse_fixes(fixes)
    compare = distro_compare(family)
    for release in releases:
        raw = by_release.get(release)
        if raw is None:
            continue
        if raw == "0":
            return None
        usable = _usable(installed, raw, family)
        if not usable:
            return None
        if family != "rpm":
            return usable[0]
        newest = max(usable, key=functools.cmp_to_key(compare))  # the version to reach
        return newest if installed is None or compare(installed, newest) < 0 else None
    return None


def lookup_names(pkg) -> list[str]:
    """The names a package's fix rows may be filed under. Debian and Ubuntu data is filed by source package. Red Hat
    family data is filed under the root of an erratum's binary packages ("openssh" for openssh-server), so an rpm is
    looked up by its own name, its source name, and each hyphen-prefix of either."""
    from app.services.matcher import source_name  # local import: matcher must not depend on this module

    if pkg.install_source != "rpm":
        return [source_name(pkg)]
    names: list[str] = []
    for base in (pkg.name.lower(), source_name(pkg)):
        parts = base.split("-")
        for n in range(len(parts), 0, -1):
            candidate = "-".join(parts[:n])
            if len(candidate) >= 2 and candidate not in names:
                names.append(candidate)
    return names


def find_entry(pkg, cve: str, fixes: dict[tuple[str, str], str]) -> str | None:
    for name in lookup_names(pkg):
        entry = fixes.get((name, cve))
        if entry is not None:
            return entry
    return None


def drop_fixed(
    packages: dict,  # package id -> PackageRef (the group representatives that matched)
    matches: dict,  # package id -> set of CVE ids
    fixes: dict[tuple[str, str], str],  # (package or source name, CVE) -> "release=version|..."
    distro: Distro,
) -> tuple[dict, int]:
    """Remove CVEs the distro has already fixed. Returns (remaining matches, how many were removed)."""
    kept: dict = {}
    removed = 0
    for pkg_id, cves in matches.items():
        pkg = packages[pkg_id]
        if pkg.install_source != distro.family:
            kept[pkg_id] = cves
            continue
        remaining = set()
        for cve in cves:
            entry = find_entry(pkg, cve, fixes)
            if entry is not None and is_fixed(pkg.effective_version, entry, distro.releases, distro.family):
                removed += 1
            else:
                remaining.add(cve)
        if remaining:
            kept[pkg_id] = remaining
    return kept, removed
