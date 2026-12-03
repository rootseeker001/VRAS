"""NVD (National Vulnerability Database) CVE feed, API 2.0.

Flow: fetch pages of CVEs -> parse -> upsert into `cves` and `cpe_matches`.

Space note (Supabase free tier is 500 MB): we keep only application/OS CPE
matches that are marked vulnerable, do not store the raw NVD JSON, and skip
CVEs published before NVD_MIN_YEAR.
"""

import asyncio
import json
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from app.services.cpe import parse_cpe23

log = logging.getLogger(__name__)

MAX_REFERENCES = 3  # reference links were over half of each CVE row; the dashboard needs only a few
USEFUL_TAGS = ("Vendor Advisory", "Patch", "Third Party Advisory", "Exploit")  # kept first
RETRY_STATUSES = {403, 408, 429, 500, 502, 503, 504, 520, 521, 522, 523, 524}  # NVD answers 403 when rate-limited; 52x are Cloudflare timeouts


@dataclass(frozen=True)
class ParsedMatch:
    cpe23uri: str
    part: str
    vendor: str
    product: str
    start_including: str | None = None
    start_excluding: str | None = None
    end_including: str | None = None
    end_excluding: str | None = None


@dataclass
class ParsedCve:
    cve_id: str
    description: str
    cvss_v3_score: float | None
    cvss_v3_vector: str | None
    cvss_v2_score: float | None
    severity: str | None
    published_at: datetime | None
    last_modified_at: datetime | None
    cwe_ids: list[str] = field(default_factory=list)
    reference_links: list[dict] = field(default_factory=list)
    matches: list[ParsedMatch] = field(default_factory=list)


# ---------------------------------------------------------------- parsing


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)  # NVD timestamps are UTC


def _pick_metric(metrics: dict, key: str) -> dict | None:
    entries = metrics.get(key) or []
    if not entries:
        return None
    primary = [e for e in entries if e.get("type") == "Primary"]
    return (primary or entries)[0]


def is_rejected(vuln: dict) -> bool:
    return (vuln.get("cve", {}).get("vulnStatus") or "").lower() == "rejected"


def parse_vulnerability(vuln: dict) -> ParsedCve | None:
    """One element of the NVD response's `vulnerabilities` list -> ParsedCve."""
    cve = vuln.get("cve") or {}
    cve_id = cve.get("id")
    if not cve_id or is_rejected(vuln):
        return None

    description = next(
        (d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), ""
    )

    metrics = cve.get("metrics") or {}
    v3 = _pick_metric(metrics, "cvssMetricV31") or _pick_metric(metrics, "cvssMetricV30")
    v2 = _pick_metric(metrics, "cvssMetricV2")
    v3_data = (v3 or {}).get("cvssData", {})
    v2_data = (v2 or {}).get("cvssData", {})
    severity = v3_data.get("baseSeverity") or (v2 or {}).get("baseSeverity")

    cwes = []
    for weakness in cve.get("weaknesses", []):
        for d in weakness.get("description", []):
            value = d.get("value", "")
            if value.startswith("CWE-") and value not in cwes:
                cwes.append(value)

    # Keep the few most useful links (vendor advisories and patches first), URLs only.
    candidates = [r for r in cve.get("references", []) if r.get("url")]
    candidates.sort(key=lambda r: min((USEFUL_TAGS.index(t) for t in r.get("tags", []) if t in USEFUL_TAGS), default=len(USEFUL_TAGS)))
    refs = [{"url": r["url"]} for r in candidates[:MAX_REFERENCES]]

    matches: dict[tuple, ParsedMatch] = {}
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                cpe = parse_cpe23(m.get("criteria", ""))
                if cpe is None or cpe.part not in ("a", "o"):
                    continue
                pm = ParsedMatch(
                    cpe23uri=m["criteria"],
                    part=cpe.part,
                    vendor=cpe.vendor,
                    product=cpe.product,
                    start_including=m.get("versionStartIncluding"),
                    start_excluding=m.get("versionStartExcluding"),
                    end_including=m.get("versionEndIncluding"),
                    end_excluding=m.get("versionEndExcluding"),
                )
                matches[(pm.cpe23uri, pm.start_including, pm.start_excluding,
                         pm.end_including, pm.end_excluding)] = pm  # fmt: skip

    return ParsedCve(
        cve_id=cve_id,
        description=description,
        cvss_v3_score=v3_data.get("baseScore"),
        cvss_v3_vector=v3_data.get("vectorString"),
        cvss_v2_score=v2_data.get("baseScore"),
        severity=severity.upper() if severity else None,
        published_at=_parse_dt(cve.get("published")),
        last_modified_at=_parse_dt(cve.get("lastModified")),
        cwe_ids=cwes,
        reference_links=refs,
        matches=list(matches.values()),
    )


# ---------------------------------------------------------------- fetching


def date_windows(start: datetime, end: datetime, days: int = 100):
    """NVD allows at most 120 days per date-range query; yield (start, end) chunks."""
    cursor = start
    while cursor < end:
        nxt = min(cursor + timedelta(days=days), end)
        yield cursor, nxt
        cursor = nxt


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="milliseconds")


async def _get_json(
    client: httpx.AsyncClient,
    url: str,
    params: dict,
    headers: dict,
    sleep: Callable[[float], Awaitable[None]],
    attempts: int = 8,  # waits 6+12+24+48+96+120+120 s = about 7 minutes before giving up
) -> dict:
    delay = 6.0
    for attempt in range(1, attempts + 1):
        try:
            resp = await client.get(url, params=params, headers=headers, timeout=60)
        except httpx.TransportError as exc:
            if attempt == attempts:
                raise
            log.warning("NVD request failed (%s); retry %d", exc, attempt)
        else:
            if resp.status_code == 200:
                return resp.json()
            if resp.status_code not in RETRY_STATUSES or attempt == attempts:
                resp.raise_for_status()
            log.warning("NVD returned %s; retry %d", resp.status_code, attempt)
        await sleep(min(delay, 120))
        delay *= 2
    raise RuntimeError("unreachable")


async def fetch_pages(
    client: httpx.AsyncClient,
    base_url: str,
    api_key: str,
    start: datetime,
    end: datetime,
    mode: str,  # "pub" (by published date) or "lastMod" (by last-modified date)
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    on_window: Callable[[datetime], None] | None = None,
) -> AsyncIterator[list[dict]]:
    """Yield lists of raw `vulnerabilities`, one list per NVD page.
    `on_window(start)` is called when a date window begins (everything before it is complete)."""
    headers = {"User-Agent": "vras-sync/0.1"}
    if api_key:
        headers["apiKey"] = api_key
    pause = 0.8 if api_key else 6.5  # NVD: 50 req/30s with a key, 5 req/30s without
    for w_start, w_end in date_windows(start, end):
        if on_window:
            on_window(w_start)
        index = 0
        while True:
            params = {
                "resultsPerPage": 2000,
                "startIndex": index,
                f"{mode}StartDate": _iso(w_start),
                f"{mode}EndDate": _iso(w_end),
            }
            data = await _get_json(client, base_url, params, headers, sleep)
            vulns = data.get("vulnerabilities", [])
            if vulns:
                yield vulns
            index += len(vulns)
            await sleep(pause)
            if not vulns or index >= data.get("totalResults", 0):
                break


# ---------------------------------------------------------------- storing

_UPSERT_CVES = text(
    """
    INSERT INTO cves (cve_id, description, cvss_v3_score, cvss_v3_vector, cvss_v2_score,
                      severity, published_at, last_modified_at, cwe_ids, reference_links, synced_at)
    SELECT x.cve_id, x.description, x.cvss_v3_score, x.cvss_v3_vector, x.cvss_v2_score,
           x.severity, x.published_at, x.last_modified_at, x.cwe_ids,
           COALESCE(x.reference_links, '[]'::jsonb), NOW()
    FROM jsonb_to_recordset(CAST(:payload AS jsonb)) AS x(
        cve_id text, description text, cvss_v3_score numeric, cvss_v3_vector text,
        cvss_v2_score numeric, severity text, published_at timestamptz,
        last_modified_at timestamptz, cwe_ids text[], reference_links jsonb)
    ON CONFLICT (cve_id) DO UPDATE SET
        description = EXCLUDED.description,
        cvss_v3_score = EXCLUDED.cvss_v3_score,
        cvss_v3_vector = EXCLUDED.cvss_v3_vector,
        cvss_v2_score = EXCLUDED.cvss_v2_score,
        severity = EXCLUDED.severity,
        published_at = EXCLUDED.published_at,
        last_modified_at = EXCLUDED.last_modified_at,
        cwe_ids = EXCLUDED.cwe_ids,
        reference_links = EXCLUDED.reference_links,
        synced_at = NOW()
    """
)

_DELETE_MATCHES = text("DELETE FROM cpe_matches WHERE cve_id = ANY(CAST(:ids AS text[]))")

_INSERT_MATCHES = text(
    """
    INSERT INTO cpe_matches (cve_id, cpe23uri, cpe_part, cpe_vendor, cpe_product,
                             version_start_including, version_start_excluding,
                             version_end_including, version_end_excluding)
    SELECT x.cve_id, x.cpe23uri, x.cpe_part, x.cpe_vendor, x.cpe_product,
           x.version_start_including, x.version_start_excluding,
           x.version_end_including, x.version_end_excluding
    FROM jsonb_to_recordset(CAST(:payload AS jsonb)) AS x(
        cve_id text, cpe23uri text, cpe_part text, cpe_vendor text, cpe_product text,
        version_start_including text, version_start_excluding text,
        version_end_including text, version_end_excluding text)
    """
)

_DELETE_CVES = text("DELETE FROM cves WHERE cve_id = ANY(CAST(:ids AS text[]))")


def _cve_json(c: ParsedCve) -> dict:
    return {
        "cve_id": c.cve_id,
        "description": c.description,
        "cvss_v3_score": c.cvss_v3_score,
        "cvss_v3_vector": c.cvss_v3_vector,
        "cvss_v2_score": c.cvss_v2_score,
        "severity": c.severity,
        "published_at": c.published_at.isoformat() if c.published_at else None,
        "last_modified_at": c.last_modified_at.isoformat() if c.last_modified_at else None,
        "cwe_ids": c.cwe_ids,
        "reference_links": c.reference_links,
    }


async def store_cves(conn: AsyncConnection, cves: list[ParsedCve]) -> int:
    """Upsert CVEs and replace their CPE matches. Returns number of CVEs stored."""
    if not cves:
        return 0
    ids = [c.cve_id for c in cves]
    await conn.execute(_UPSERT_CVES, {"payload": json.dumps([_cve_json(c) for c in cves])})
    await conn.execute(_DELETE_MATCHES, {"ids": ids})
    rows = [
        {
            "cve_id": c.cve_id,
            "cpe23uri": m.cpe23uri,
            "cpe_part": m.part,
            "cpe_vendor": m.vendor,
            "cpe_product": m.product,
            "version_start_including": m.start_including,
            "version_start_excluding": m.start_excluding,
            "version_end_including": m.end_including,
            "version_end_excluding": m.end_excluding,
        }
        for c in cves
        for m in c.matches
    ]
    for i in range(0, len(rows), 20000):  # keep each statement a sensible size
        await conn.execute(_INSERT_MATCHES, {"payload": json.dumps(rows[i : i + 20000])})
    return len(cves)


async def delete_cves(conn: AsyncConnection, cve_ids: list[str]) -> None:
    if cve_ids:
        await conn.execute(_DELETE_CVES, {"ids": cve_ids})


def keep_cve(parsed: ParsedCve, min_year: int) -> bool:
    return parsed.published_at is None or parsed.published_at.year >= min_year
