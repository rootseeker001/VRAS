"""Ubuntu security data, from Canonical's OSV records.

Source: the `osv/cve/<year>/UBUNTU-CVE-<id>.json` files of
https://github.com/canonical/ubuntu-security-notices (the workflow checks the years
we track out with git). Each file looks like

    { "id": "UBUNTU-CVE-2024-2398", "upstream": ["CVE-2024-2398"],
      "affected": [ { "package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "curl"},
                      "ranges": [ {"type": "ECOSYSTEM",
                                   "events": [{"introduced": "0"}, {"fixed": "7.81.0-1ubuntu1.16"}]} ] },
                    { "package": {"ecosystem": "Ubuntu:Pro:16.04:LTS", ...}, ... } ] }

`name` is the *source* package. Ubuntu Pro / ESM entries are skipped: they describe fixes
that only machines with a Pro subscription receive, so they say nothing about a normal install.
"""

import json
import logging
import re
from collections.abc import Iterator
from pathlib import Path

from app.services.feeds.distrofixes import FixRow

log = logging.getLogger(__name__)

DISTRO = "ubuntu"
_ECOSYSTEM = re.compile(r"Ubuntu:(\d{2}\.\d{2})(?::LTS)?")


def _fixed_version(ranges: list[dict]) -> str | None:
    """The fix version when the record is the simple 'affected from the start until F' shape."""
    for r in ranges:
        if r.get("type") != "ECOSYSTEM":
            continue
        events = r.get("events") or []
        if len(events) == 2 and events[0].get("introduced") == "0" and events[1].get("fixed"):
            return str(events[1]["fixed"])
    return None  # not fixed yet, or a shape we do not interpret: leave the finding alone


def parse_record(doc: dict) -> list[FixRow]:
    record_id = str(doc.get("id", ""))
    if not record_id.startswith("UBUNTU-CVE-"):
        return []
    cve_id = record_id[len("UBUNTU-") :]
    per_package: dict[str, dict[str, str]] = {}
    for entry in doc.get("affected") or []:
        pkg = entry.get("package") or {}
        m = _ECOSYSTEM.fullmatch(str(pkg.get("ecosystem", "")))
        fixed = _fixed_version(entry.get("ranges") or [])
        if not m or not fixed or not pkg.get("name"):
            continue
        per_package.setdefault(str(pkg["name"]), {})[m.group(1)] = fixed
    return [
        FixRow(DISTRO, name, cve_id, "|".join(f"{rel}={ver}" for rel, ver in sorted(rels.items())))
        for name, rels in per_package.items()
    ]


def iter_rows(root: Path, min_year: int) -> Iterator[FixRow]:
    """Read every CVE record for years >= min_year from a checkout of the Ubuntu OSV repository."""
    cve_dir = root / "osv" / "cve"
    if not cve_dir.is_dir():
        raise FileNotFoundError(f"{cve_dir} not found. Check out canonical/ubuntu-security-notices there first.")
    for year_dir in sorted(cve_dir.iterdir()):
        if not (year_dir.is_dir() and year_dir.name.isdigit() and int(year_dir.name) >= min_year):
            continue
        for path in sorted(year_dir.glob("UBUNTU-CVE-*.json")):
            try:
                yield from parse_record(json.loads(path.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                log.warning("Skipping unreadable Ubuntu record %s", path)
