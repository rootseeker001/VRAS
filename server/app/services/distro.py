"""Distro fix data: is a finding already patched in the machine's own release?

NVD says "OpenSSL before 3.0.14 is vulnerable". Ubuntu 22.04 ships 3.0.2 with the
fix backported, so the installed version number is below 3.0.14 and NVD-only
matching reports a vulnerability that does not exist. The distro security trackers
record the exact package version that fixed each CVE in each release; comparing
against that removes those false positives.

Rules (deliberately conservative: when unsure, keep the finding):
  * Only dpkg packages on a recognised Debian-family release are checked.
  * A finding is dropped only if the tracker explicitly says "fixed in version F"
    (installed >= F) or "never affected" (F = "0") for THIS release.
  * No tracker entry, an unfixed entry, or an unknown release -> the finding stays.
"""

import re
from dataclasses import dataclass

from app.services.versions import dpkg_compare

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


@dataclass(frozen=True)
class Distro:
    id: str  # key used in the distro_fixes table: "debian" | "ubuntu"
    releases: tuple[str, ...]  # release keys to look up, most specific first


def parse_distro(os_version: str | None) -> Distro | None:
    """Work out the distro from the agent's /etc/os-release PRETTY_NAME, or None if unsupported.

    "Ubuntu 22.04.3 LTS" -> ubuntu 22.04     "Debian GNU/Linux 12 (bookworm)" -> debian bookworm
    "Kali GNU/Linux Rolling" -> debian sid   "Raspbian GNU/Linux 12 (bookworm)" -> debian bookworm
    """
    if not os_version:
        return None
    s = os_version.lower()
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


def is_fixed(installed: str, fixes: str, releases: tuple[str, ...]) -> bool:
    """True if the tracker says this installed version is patched (or was never affected)."""
    by_release = parse_fixes(fixes)
    for release in releases:
        fixed = by_release.get(release)
        if fixed is None:
            continue
        return fixed == "0" or dpkg_compare(installed, fixed) >= 0
    return False


def fixed_version(fixes: str, releases: tuple[str, ...]) -> str | None:
    """The package version this release fixed the CVE in, or None (not fixed yet, or never affected)."""
    by_release = parse_fixes(fixes)
    for release in releases:
        version = by_release.get(release)
        if version is None:
            continue
        return None if version == "0" else version
    return None


def drop_fixed(
    packages: dict,  # package id -> PackageRef (the group representatives that matched)
    matches: dict,  # package id -> set of CVE ids
    fixes: dict[tuple[str, str], str],  # (source package, CVE) -> "release=version|..."
    distro: Distro,
) -> tuple[dict, int]:
    """Remove CVEs the distro has already fixed. Returns (remaining matches, how many were removed)."""
    from app.services.matcher import (
        source_name,  # local import: matcher must not depend on this module
    )

    kept: dict = {}
    removed = 0
    for pkg_id, cves in matches.items():
        pkg = packages[pkg_id]
        if pkg.install_source != "dpkg":
            kept[pkg_id] = cves
            continue
        src = source_name(pkg)
        remaining = set()
        for cve in cves:
            entry = fixes.get((src, cve))
            if entry is not None and is_fixed(pkg.effective_version, entry, distro.releases):
                removed += 1
            else:
                remaining.add(cve)
        if remaining:
            kept[pkg_id] = remaining
    return kept, removed
