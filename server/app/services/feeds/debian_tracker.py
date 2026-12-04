"""Debian Security Tracker: which Debian releases already fixed which CVEs.

Source: https://security-tracker.debian.org/tracker/data/json, shaped like

    { "<source package>": { "CVE-2023-4863": { "releases": {
          "bookworm": {"status": "resolved", "fixed_version": "1.2.4-0.2+deb12u1", "urgency": "..."},
          "sid":      {"status": "resolved", "fixed_version": "1.3.2-0.1"},
          "bullseye": {"status": "open", ...} } } } }

`resolved` + a version = fixed in that version; `resolved` + "0" = this release was never
affected. `open` / `undetermined` mean still vulnerable or unknown: nothing to record.
"""

import logging

import httpx

from app.services.feeds.distrofixes import FixRow

log = logging.getLogger(__name__)

DISTRO = "debian"
RELEASES = {"bullseye", "bookworm", "trixie", "forky", "sid"}  # buster and older are end-of-life


def parse_tracker(data: dict) -> list[FixRow]:
    rows: list[FixRow] = []
    for source_package, cves in data.items():
        if not isinstance(cves, dict):
            continue
        for cve_id, info in cves.items():
            if not cve_id.startswith("CVE-") or not isinstance(info, dict):
                continue  # the tracker also holds TEMP-... placeholders
            parts = []
            for release, detail in (info.get("releases") or {}).items():
                if release not in RELEASES or not isinstance(detail, dict):
                    continue
                fixed = detail.get("fixed_version")
                if detail.get("status") == "resolved" and fixed:
                    parts.append(f"{release}={fixed}")
            if parts:
                rows.append(FixRow(DISTRO, source_package, cve_id, "|".join(sorted(parts))))
    return rows


async def download(client: httpx.AsyncClient, url: str) -> dict:
    resp = await client.get(url, timeout=300, follow_redirects=True)
    resp.raise_for_status()
    return resp.json()
