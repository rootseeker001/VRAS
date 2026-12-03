"""EPSS (Exploit Prediction Scoring System) daily scores from FIRST.org.

The daily file is a gzipped CSV. Its first line is a comment such as
    #model_version:v2025.03.14,score_date:2025-03-01T00:00:00Z
followed by the header   cve,epss,percentile   and one row per CVE.

Only CVEs we already have in `cves` are stored, and only the newest
EPSS_KEEP_DAYS days are kept, because ~250k rows per day would otherwise
exhaust a free database within weeks.
"""

import csv
import gzip
import io
import json
import logging
import re
from datetime import UTC, date, datetime

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

log = logging.getLogger(__name__)

_SCORE_DATE = re.compile(r"score_date:(\d{4}-\d{2}-\d{2})")
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")


def parse_epss_csv(content: str) -> tuple[date | None, list[tuple[str, float, float]]]:
    """Return (score_date or None, [(cve_id, epss, percentile), ...])."""
    score_date: date | None = None
    data_lines: list[str] = []
    for line in content.splitlines():
        if line.startswith("#"):
            m = _SCORE_DATE.search(line)
            if m:
                score_date = date.fromisoformat(m.group(1))
        elif line.strip():
            data_lines.append(line)

    rows: list[tuple[str, float, float]] = []
    for rec in csv.DictReader(io.StringIO("\n".join(data_lines))):
        cve = (rec.get("cve") or "").strip().upper()
        if not _CVE_ID.match(cve):
            continue
        try:
            epss = float(rec["epss"])
            pct = float(rec["percentile"])
        except (KeyError, TypeError, ValueError):
            continue
        if 0.0 <= epss <= 1.0 and 0.0 <= pct <= 1.0:
            rows.append((cve, epss, pct))
    return score_date, rows


def decode_download(content: bytes) -> str:
    if content[:2] == b"\x1f\x8b":  # gzip magic number
        content = gzip.decompress(content)
    return content.decode("utf-8", errors="replace")


async def download(client: httpx.AsyncClient, urls: list[str]) -> str:
    """Try each mirror in turn (the host has moved before)."""
    last_error: Exception | None = None
    for url in urls:
        try:
            resp = await client.get(url, timeout=120, follow_redirects=True)
            resp.raise_for_status()
            return decode_download(resp.content)
        except (httpx.HTTPError, OSError) as exc:
            log.warning("EPSS download from %s failed: %s", url, exc)
            last_error = exc
    raise RuntimeError(f"Could not download EPSS from any URL: {last_error}")


_INSERT = text(
    """
    INSERT INTO epss_scores (cve_id, score_date, epss, percentile)
    SELECT x.cve_id, CAST(:d AS date), x.epss, x.percentile
    FROM jsonb_to_recordset(CAST(:payload AS jsonb)) AS x(cve_id text, epss numeric, percentile numeric)
    JOIN cves c ON c.cve_id = x.cve_id
    ON CONFLICT (cve_id, score_date) DO UPDATE
        SET epss = EXCLUDED.epss, percentile = EXCLUDED.percentile
    """
)

_PRUNE = text("DELETE FROM epss_scores WHERE score_date <= CAST(:d AS date) - CAST(:keep AS int)")


async def store_epss(
    conn: AsyncConnection,
    score_date: date | None,
    rows: list[tuple[str, float, float]],
    keep_days: int,
) -> int:
    """Insert scores for CVEs we know about. Returns rows offered (not rows kept)."""
    day = score_date or datetime.now(UTC).date()
    for i in range(0, len(rows), 20000):
        chunk = [{"cve_id": c, "epss": e, "percentile": p} for c, e, p in rows[i : i + 20000]]
        await conn.execute(_INSERT, {"d": day, "payload": json.dumps(chunk)})
    await conn.execute(_PRUNE, {"d": day, "keep": max(keep_days, 1)})
    return len(rows)
