"""Red Hat family fix data, from the AlmaLinux and Rocky Linux errata that OSV.dev republishes (free, no account).

Source: OSV's public exports `AlmaLinux/all.zip` and `Rocky Linux/all.zip`
(https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip). Both distributions rebuild Red Hat Enterprise
Linux, so their security errata (ALSA-..., RLSA-...) name the same package versions Red Hat ships; one set of rows
serves RHEL, AlmaLinux, Rocky Linux and CentOS Stream machines. Each record looks like

    { "id": "RLSA-2026:48225", "upstream": ["CVE-2026-9538"],
      "affected": [ { "package": {"name": "perl-Algorithm-Diff", "ecosystem": "Rocky Linux:8"},
                      "ranges": [ {"type": "ECOSYSTEM",
                                   "events": [{"introduced": "0"}, {"fixed": "0:1.1903-10.module+el8.10.0+40155+64ce2d41"}]} ] } ] }

What we store, and why it differs from Debian and Ubuntu:
  * The errata name BINARY packages (openssh-server, openssh-clients ...), not the source. All the binaries of one
    erratum come from one source and carry the same fixed version, so they are folded into one row named after
    the shortest member that the others start with ("openssh"). The matcher looks a package up by its own name,
    its source name and the hyphen-prefixes of both, which reaches the same row.
  * Several errata can fix one CVE in one package: one per module stream (nodejs 18, nodejs 20), or per update
    stream. All distinct fixed versions are kept ("9=v1;v2"); `distro.is_fixed` only compares a machine's package with
    the fixes whose leading version number matches its own, so nodejs 20 is never cleared by a nodejs 18 fix.
  * Vendor tags (".alma.1", ".rocky.0.1") are cut from the fixed versions, so a package rebuilt by one distribution
    compares correctly on the others.
"""

import json
import logging
import re
import zipfile
from collections.abc import Iterable, Iterator
from pathlib import Path

from app.services.feeds.distrofixes import FixRow
from app.services.versions import rpm_compare

log = logging.getLogger(__name__)

DISTRO = "rhel"
_ECOSYSTEM = re.compile(r"^(?:AlmaLinux|Rocky Linux):(\d+)")
_CVE = re.compile(r"^CVE-(\d{4})-\d{4,7}$")
_VENDOR_TAG = re.compile(r"\.(?:alma|rocky)(?:[._][A-Za-z0-9]+)*", re.IGNORECASE)
MAX_FIXES_PER_RELEASE = 12  # distinct fixed versions kept for one package, CVE and release (newest win)


def clean_version(version: str) -> str:
    return _VENDOR_TAG.sub("", version.strip())


def _fixed_version(ranges: list[dict]) -> str | None:
    """The fix when the range is the simple 'affected from the start until F' shape (anything else: leave alone)."""
    for r in ranges:
        if r.get("type") != "ECOSYSTEM":
            continue
        events = r.get("events") or []
        if len(events) == 2 and events[0].get("introduced") == "0" and events[1].get("fixed"):
            return clean_version(str(events[1]["fixed"]))
    return None


def _cves(doc: dict, min_year: int) -> list[str]:
    found = set()
    for key in ("upstream", "aliases", "related"):
        for value in doc.get(key) or []:
            m = _CVE.match(str(value))
            if m and int(m.group(1)) >= min_year:
                found.add(str(value))
    return sorted(found)


def _roots(names: Iterable[str]) -> dict[str, str]:
    """Map each binary name to the shortest name in the set that it equals or starts with (plus a hyphen)."""
    ordered = sorted(set(names), key=lambda n: (len(n), n))
    out: dict[str, str] = {}
    for name in ordered:
        out[name] = next((r for r in ordered if r == name or name.startswith(r + "-")), name)
    return out


def parse_record(doc: dict, min_year: int = 0) -> Iterator[tuple[str, str, str, set[str]]]:
    """Yield (root package, CVE, release, {fixed versions}) for one erratum."""
    cves = _cves(doc, min_year)
    if not cves:
        return
    per_release: dict[str, dict[str, set[str]]] = {}
    for entry in doc.get("affected") or []:
        pkg = entry.get("package") or {}
        m = _ECOSYSTEM.match(str(pkg.get("ecosystem", "")))
        fixed = _fixed_version(entry.get("ranges") or [])
        name = str(pkg.get("name") or "").strip().lower()
        if not m or not fixed or not name:
            continue
        per_release.setdefault(m.group(1), {}).setdefault(name, set()).add(fixed)
    roots = _roots(name for by_name in per_release.values() for name in by_name)  # one root across all releases
    for release, by_name in per_release.items():
        folded: dict[str, set[str]] = {}
        for name, versions in by_name.items():
            folded.setdefault(roots[name], set()).update(versions)
        for root, versions in folded.items():
            for cve in cves:
                yield root, cve, release, versions


def build_rows(records: Iterable[tuple[str, str, str, set[str]]]) -> list[FixRow]:
    """Merge every erratum's fixes per (package, CVE, release) and format them for the distro_fixes table."""
    merged: dict[tuple[str, str], dict[str, set[str]]] = {}
    for root, cve, release, versions in records:
        merged.setdefault((root, cve), {}).setdefault(release, set()).update(versions)
    rows = []
    for (root, cve), by_release in sorted(merged.items()):
        parts = []
        for release, versions in sorted(by_release.items()):
            ordered = sorted(versions, key=_Order)[-MAX_FIXES_PER_RELEASE:]
            parts.append(f"{release}=" + ";".join(ordered))
        rows.append(FixRow(DISTRO, root, cve, "|".join(parts)))
    return rows


class _Order:
    """Sort key using the RPM version comparison."""

    __slots__ = ("v",)

    def __init__(self, v: str):
        self.v = v

    def __lt__(self, other: "_Order") -> bool:
        return rpm_compare(self.v, other.v) < 0


def _documents(root: Path) -> Iterator[dict]:
    """Every JSON record under a directory: inside .zip exports, or as loose .json files."""
    if not root.is_dir():
        raise FileNotFoundError(f"{root} not found. Download the AlmaLinux and Rocky Linux OSV exports there first.")
    for path in sorted(root.rglob("*")):
        if path.suffix == ".zip":
            with zipfile.ZipFile(path) as z:
                for name in z.namelist():
                    if not name.endswith(".json"):
                        continue
                    try:
                        yield json.loads(z.read(name))
                    except ValueError:
                        log.warning("Skipping unreadable record %s in %s", name, path.name)
        elif path.suffix == ".json":
            try:
                yield json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                log.warning("Skipping unreadable record %s", path)


def iter_rows(root: Path, min_year: int) -> list[FixRow]:
    def records() -> Iterator[tuple[str, str, str, set[str]]]:
        for doc in _documents(root):
            if isinstance(doc, dict):
                yield from parse_record(doc, min_year)

    return build_rows(records())
