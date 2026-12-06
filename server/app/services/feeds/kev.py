"""CISA Known Exploited Vulnerabilities: CVEs attackers are exploiting right now.

Much stronger evidence than "a proof of concept exists" (ExploitDB), so it feeds the same
`has_exploit` signal. Source JSON: {"vulnerabilities": [{"cveID": "CVE-2023-4966", ...}, ...]}.
"""

import json
import re
from dataclasses import dataclass
from datetime import date

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

_CVE = re.compile(r"CVE-\d{4}-\d{4,}")


@dataclass(frozen=True)
class KevEntry:
    cve_id: str
    name: str
    ransomware: bool
    date_added: date | None = None
    due_date: date | None = None  # CISA's deadline for US federal agencies: a useful "fix by" for everyone


def _date(value) -> date | None:
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def parse_kev(doc: dict) -> list[KevEntry]:
    entries: dict[str, KevEntry] = {}
    for v in doc.get("vulnerabilities") or []:
        cve = str(v.get("cveID", "")).strip().upper()
        if _CVE.fullmatch(cve):
            entries[cve] = KevEntry(
                cve,
                str(v.get("vulnerabilityName", ""))[:200],
                v.get("knownRansomwareCampaignUse") == "Known",
                _date(v.get("dateAdded")),
                _date(v.get("dueDate")),
            )
    return list(entries.values())


async def download(client: httpx.AsyncClient, urls: list[str]) -> dict:
    """Try each URL in turn (the official site, then the CISA GitHub mirror)."""
    last: Exception | None = None
    for url in urls:
        try:
            resp = await client.get(url, timeout=60, follow_redirects=True)
            resp.raise_for_status()
            return resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            last = exc
    raise RuntimeError(f"Could not download the CISA KEV catalog from any source: {last}")


_INSERT = text(
    """
    INSERT INTO exploit_references (cve_id, source, exploit_id, exploit_url, exploit_type, verified)
    SELECT x.cve_id, 'cisa_kev', x.cve_id, 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', NULL, TRUE
    FROM jsonb_to_recordset(CAST(:payload AS jsonb)) AS x(cve_id text)
    JOIN cves c ON c.cve_id = x.cve_id
    ON CONFLICT (cve_id, source, exploit_id) DO NOTHING
    """
)


_INSERT_CATALOG = text(
    """
    INSERT INTO kev_catalog (cve_id, name, date_added, due_date, ransomware)
    SELECT x.cve_id, x.name, CAST(x.date_added AS date), CAST(x.due_date AS date), x.ransomware
    FROM jsonb_to_recordset(CAST(:payload AS jsonb)) AS x(
        cve_id text, name text, date_added text, due_date text, ransomware boolean)
    ON CONFLICT (cve_id) DO NOTHING
    """
)


async def store_kev(conn: AsyncConnection, entries: list[KevEntry]) -> int:
    """Replace the KEV rows with the current catalog. Returns how many CVEs we track that are in it."""
    await conn.execute(text("DELETE FROM exploit_references WHERE source = 'cisa_kev'"))
    await conn.execute(_INSERT, {"payload": json.dumps([{"cve_id": e.cve_id} for e in entries])})
    await conn.execute(text("DELETE FROM kev_catalog"))
    catalog = [
        {
            "cve_id": e.cve_id,
            "name": e.name,
            "date_added": e.date_added.isoformat() if e.date_added else None,
            "due_date": e.due_date.isoformat() if e.due_date else None,
            "ransomware": e.ransomware,
        }
        for e in entries
    ]
    await conn.execute(_INSERT_CATALOG, {"payload": json.dumps(catalog)})
    return (
        await conn.execute(text("SELECT count(*) FROM exploit_references WHERE source = 'cisa_kev'"))
    ).scalar_one()
