"""Feed parsers (no database) and loaders/sync jobs (real PostgreSQL).

Fixtures:
  * exploitdb_sample.csv  - rows copied from the real ExploitDB CSV.
  * nvd_sample.json, epss_sample.csv - hand-written to follow the documented
    NVD API 2.0 and EPSS formats (those two hosts are not reachable from the
    environment these tests were developed in), so the first real sync is the
    true test of those two parsers.
"""

import gzip
import json
from datetime import UTC, date, datetime
from pathlib import Path

import httpx
import pytest
from sqlalchemy import text

from app.config import Settings
from app.services import sync
from app.services.feeds import epss, exploitdb, nvd

FIXTURES = Path(__file__).parent / "fixtures"
NVD_SAMPLE = json.loads((FIXTURES / "nvd_sample.json").read_text())


# ---------------------------------------------------------------- NVD parsing


def parsed_by_id():
    out = {}
    for v in NVD_SAMPLE["vulnerabilities"]:
        p = nvd.parse_vulnerability(v)
        if p:
            out[p.cve_id] = p
    return out


def test_nvd_log4shell_fields():
    c = parsed_by_id()["CVE-2021-44228"]
    assert c.description.startswith("Apache Log4j2 2.0-beta9")  # English, not Spanish
    assert c.cvss_v3_score == 10.0  # the Primary (NVD) score, not the 9.8 Secondary
    assert c.cvss_v3_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    assert c.cvss_v2_score == 9.3
    assert c.severity == "CRITICAL"
    assert c.cwe_ids == ["CWE-20", "CWE-917"]  # NVD-CWE-Other is not a real CWE
    assert c.published_at == datetime(2021, 12, 10, 10, 15, 9, 143000, tzinfo=UTC)
    assert len(c.reference_links) == 2
    assert set(c.reference_links[1]) == {"url"}  # URLs only: tags/sources cost space and aren't shown


def test_nvd_only_vulnerable_application_and_os_matches_are_kept():
    c = parsed_by_id()["CVE-2021-44228"]
    products = sorted((m.vendor, m.product) for m in c.matches)
    # 4 log4j rows + vendor_x:app; the "running on" Windows row (vulnerable=false)
    # and the hardware row are dropped.
    assert products == [("apache", "log4j")] * 4 + [("vendor_x", "app")]
    ranges = {(m.start_including, m.end_excluding) for m in c.matches if m.product == "log4j"}
    assert ("2.13.0", "2.15.0") in ranges


def test_nvd_v2_only_cve():
    c = parsed_by_id()["CVE-2019-0001"]
    assert c.cvss_v3_score is None and c.cvss_v2_score == 5.0
    assert c.severity == "MEDIUM"
    assert [(m.product, m.cpe23uri) for m in c.matches] == [
        ("vim", "cpe:2.3:a:vim:vim:8.0:*:*:*:*:*:*:*")
    ]


def test_nvd_unanalyzed_and_rejected():
    ids = parsed_by_id()
    assert ids["CVE-2024-0002"].cvss_v3_score is None
    assert ids["CVE-2024-0002"].matches == []
    assert "CVE-2020-9999" not in ids
    assert nvd.is_rejected(NVD_SAMPLE["vulnerabilities"][2])


def test_only_a_few_useful_reference_links_are_stored():
    refs = [
        {"url": f"https://example.com/{i}", "source": "x", "tags": tags}
        for i, tags in enumerate([[], ["Issue Tracking"], ["Patch"], [], ["Vendor Advisory"], ["Exploit"]])
    ]
    vuln = {"cve": {"id": "CVE-2024-0001", "descriptions": [], "references": refs}}
    stored = nvd.parse_vulnerability(vuln).reference_links
    assert [r["url"] for r in stored] == [
        "https://example.com/4",  # vendor advisory
        "https://example.com/2",  # patch
        "https://example.com/5",  # exploit
    ]


def test_nvd_min_year_filter():
    ids = parsed_by_id()
    assert nvd.keep_cve(ids["CVE-2019-0001"], 2018)
    assert not nvd.keep_cve(ids["CVE-2019-0001"], 2020)


# ---------------------------------------------------------------- NVD fetching


def test_date_windows_never_exceed_the_api_limit():
    start, end = datetime(2024, 1, 1, tzinfo=UTC), datetime(2024, 12, 31, tzinfo=UTC)
    windows = list(nvd.date_windows(start, end, days=100))
    assert windows[0][0] == start and windows[-1][1] == end
    assert all((b - a).days <= 100 for a, b in windows)
    assert all(windows[i][1] == windows[i + 1][0] for i in range(len(windows) - 1))


async def collect(gen):
    return [page async for page in gen]


async def test_fetch_pages_paginates_across_windows_and_sends_api_key():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        q = dict(request.url.params)
        seen.append((q, request.headers.get("apikey")))
        index = int(q["startIndex"])
        vulns = [{"cve": {"id": f"CVE-2024-{index:04d}"}}, {"cve": {"id": f"CVE-2024-{index + 1:04d}"}}]
        return httpx.Response(200, json={"totalResults": 3, "vulnerabilities": vulns[: 2 if index == 0 else 1]})

    async def no_sleep(_):
        pass

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        pages = await collect(
            nvd.fetch_pages(
                client, "https://nvd.test/api", "secret-key",
                datetime(2024, 1, 1, tzinfo=UTC), datetime(2024, 7, 1, tzinfo=UTC), "pub", no_sleep,
            )  # fmt: skip
        )
    assert [len(p) for p in pages] == [2, 1, 2, 1]  # two windows x two pages
    assert all(h == "secret-key" for _, h in seen)
    assert all("pubStartDate" in q and "pubEndDate" in q and q["resultsPerPage"] == "2000" for q, _ in seen)
    assert [q["startIndex"] for q, _ in seen] == ["0", "2", "0", "2"]


async def test_fetch_retries_when_rate_limited():
    calls = {"n": 0}
    delays = []

    def handler(request):
        calls["n"] += 1
        if calls["n"] <= 2:
            return httpx.Response(403)
        return httpx.Response(200, json={"totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2024-0001"}}]})

    async def fake_sleep(s):
        delays.append(s)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        pages = await collect(
            nvd.fetch_pages(client, "https://nvd.test/api", "",
                            datetime(2024, 1, 1, tzinfo=UTC), datetime(2024, 1, 2, tzinfo=UTC), "lastMod", fake_sleep)
        )  # fmt: skip
    assert len(pages) == 1 and calls["n"] == 3
    assert delays[0] == 6.0 and delays[1] == 12.0  # exponential backoff
    assert 6.5 in delays  # polite pause between requests without an API key


async def test_fetch_gives_up_on_a_real_error():
    def handler(request):
        return httpx.Response(404)

    async def no_sleep(_):
        pass

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(httpx.HTTPStatusError):
            await collect(
                nvd.fetch_pages(client, "https://nvd.test/api", "",
                                datetime(2024, 1, 1, tzinfo=UTC), datetime(2024, 1, 2, tzinfo=UTC), "pub", no_sleep)
            )  # fmt: skip


# ---------------------------------------------------------------- EPSS / ExploitDB parsing


def test_epss_parse():
    day, rows = epss.parse_epss_csv((FIXTURES / "epss_sample.csv").read_text())
    assert day == date(2025, 4, 1)
    assert [r[0] for r in rows] == [
        "CVE-2021-44228", "CVE-2014-0160", "CVE-2017-0144", "CVE-2019-0001", "CVE-2024-0002",
    ]  # fmt: skip
    assert rows[0] == ("CVE-2021-44228", 0.97565, 1.0)  # junk and out-of-range rows are dropped


def test_epss_gzip_download_is_decoded():
    raw = (FIXTURES / "epss_sample.csv").read_bytes()
    assert epss.decode_download(gzip.compress(raw)) == raw.decode()
    assert epss.decode_download(raw) == raw.decode()


async def test_epss_download_falls_back_to_the_next_mirror():
    raw = gzip.compress((FIXTURES / "epss_sample.csv").read_bytes())

    def handler(request):
        if request.url.host == "old.test":
            return httpx.Response(500)
        return httpx.Response(200, content=raw)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        content = await epss.download(client, ["https://old.test/e.gz", "https://new.test/e.gz"])
    assert content.startswith("#model_version")


def test_exploitdb_parse_real_rows():
    refs = exploitdb.parse_exploitdb_csv((FIXTURES / "exploitdb_sample.csv").read_text())
    by_pair = {(r.cve_id, r.exploit_id): r for r in refs}
    assert ("CVE-2021-44228", "EDB-50592") in by_pair
    assert by_pair[("CVE-2021-44228", "EDB-50592")].url == "https://www.exploit-db.com/exploits/50592"
    # one exploit that lists two CVEs yields two references (Heartbleed)
    assert ("CVE-2014-0160", "EDB-32764") in by_pair and ("CVE-2014-0346", "EDB-32764") in by_pair
    assert by_pair[("CVE-2014-0160", "EDB-32764")].verified is True
    assert by_pair[("CVE-2014-0160", "EDB-32764")].exploit_type == "remote"
    assert all(r.cve_id.startswith("CVE-") for r in refs)  # OSVDB etc. ignored


# ---------------------------------------------------------------- loaders (real PostgreSQL)


async def load_sample_cves(engine):
    async with engine.begin() as conn:
        return await nvd.store_cves(conn, list(parsed_by_id().values()))


async def count(engine, table):
    async with engine.begin() as conn:
        return (await conn.execute(text(f"SELECT count(*) FROM {table}"))).scalar()


async def test_store_cves_is_idempotent(db):
    assert await load_sample_cves(db) == 3
    assert (await count(db, "cves"), await count(db, "cpe_matches")) == (3, 6)
    await load_sample_cves(db)  # same data again: no duplicates
    assert (await count(db, "cves"), await count(db, "cpe_matches")) == (3, 6)


async def test_store_cves_replaces_changed_matches_and_keeps_types(db):
    await load_sample_cves(db)
    changed = parsed_by_id()["CVE-2021-44228"]
    changed.matches = changed.matches[:1]
    changed.cvss_v3_score = 9.0
    async with db.begin() as conn:
        await nvd.store_cves(conn, [changed])
    async with db.begin() as conn:
        n = (await conn.execute(text("SELECT count(*) FROM cpe_matches WHERE cve_id='CVE-2021-44228'"))).scalar()
        row = (await conn.execute(text("SELECT cvss_v3_score, cwe_ids, reference_links, published_at FROM cves WHERE cve_id='CVE-2021-44228'"))).one()
    assert n == 1 and float(row.cvss_v3_score) == 9.0
    assert row.cwe_ids == ["CWE-20", "CWE-917"]
    assert row.reference_links[0]["url"].startswith("https://logging.apache.org")
    assert row.published_at.year == 2021


async def test_delete_cves_removes_rejected_ones(db):
    await load_sample_cves(db)
    async with db.begin() as conn:
        await nvd.delete_cves(conn, ["CVE-2019-0001"])
    assert await count(db, "cves") == 2
    assert await count(db, "cpe_matches") == 5  # its match went with it


async def test_epss_store_skips_unknown_cves_and_prunes_old_days(db):
    await load_sample_cves(db)
    day, rows = epss.parse_epss_csv((FIXTURES / "epss_sample.csv").read_text())
    async with db.begin() as conn:
        await epss.store_epss(conn, day, rows, keep_days=1)
    assert await count(db, "epss_scores") == 3  # 44228, 2019-0001, 2024-0002 exist; others skipped
    async with db.begin() as conn:
        await epss.store_epss(conn, date(2025, 4, 2), rows, keep_days=1)
    async with db.begin() as conn:
        days = [r[0] for r in await conn.execute(text("SELECT DISTINCT score_date FROM epss_scores"))]
    assert days == [date(2025, 4, 2)]  # yesterday pruned


async def test_exploitdb_store(db):
    await load_sample_cves(db)
    refs = exploitdb.parse_exploitdb_csv((FIXTURES / "exploitdb_sample.csv").read_text())
    expected = len([r for r in refs if r.cve_id in {"CVE-2021-44228", "CVE-2019-0001", "CVE-2024-0002"}])
    async with db.begin() as conn:
        await exploitdb.store_exploits(conn, refs)
        await exploitdb.store_exploits(conn, refs)  # twice: still no duplicates
    assert await count(db, "exploit_references") == expected >= 2


# ---------------------------------------------------------------- sync jobs


async def test_run_job_logs_success_and_failure(db):
    async def ok():
        return 7, {"x": 1}

    async def boom():
        raise RuntimeError("feed is down")

    assert await sync.run_job(db, "epss", ok) == 7
    with pytest.raises(RuntimeError):
        await sync.run_job(db, "exploitdb", boom)
    async with db.begin() as conn:
        rows = {r.job_type: r for r in await conn.execute(text("SELECT * FROM sync_jobs"))}
    assert rows["epss"].status == "success" and rows["epss"].records_synced == 7
    assert rows["exploitdb"].status == "failed" and "feed is down" in rows["exploitdb"].error_message


async def test_sync_nvd_initial_then_incremental(db):
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(dict(request.url.params))
        if len(requests) == 1:  # only the very first window has data
            return httpx.Response(200, json=NVD_SAMPLE)
        return httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})

    async def no_sleep(_):
        pass

    settings = Settings(_env_file=None, nvd_min_year=2018, nvd_api_key="k")
    now = datetime(2024, 1, 20, tzinfo=UTC)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        stored = await sync.sync_nvd(db, settings, client, now=now, sleep=no_sleep)
        # rejected CVE is dropped, the other three (published 2018+) are stored
        assert stored == 3 and await count(db, "cves") == 3
        assert all("pubStartDate" in r for r in requests)  # first run: everything since min year

        requests.clear()
        await sync.sync_nvd(db, settings, client, now=datetime(2024, 1, 21, tzinfo=UTC), sleep=no_sleep)
        assert all("lastModStartDate" in r for r in requests)  # second run: only changes
        assert requests[0]["lastModStartDate"].startswith("2024-01-19T23:00:00")  # cursor minus 1h overlap
    assert await count(db, "cves") == 3  # idempotent


async def test_sync_stops_when_the_database_gets_too_large(db):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=NVD_SAMPLE)

    async def no_sleep(_):
        pass

    settings = Settings(_env_file=None, nvd_min_year=2018, nvd_api_key="k", db_size_limit_mb=1)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(sync.DatabaseTooLargeError):
            await sync.sync_nvd(db, settings, client, now=datetime(2024, 1, 20, tzinfo=UTC), sleep=no_sleep)
    async with db.begin() as conn:
        job = (await conn.execute(text("SELECT status, error_message FROM sync_jobs"))).one()
    assert job.status == "failed" and "DB_SIZE_LIMIT_MB" in job.error_message


async def test_cloudflare_timeouts_are_retried():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(522) if len(calls) < 3 else httpx.Response(200, json={"vulnerabilities": []})

    async def no_sleep(_):
        pass

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        data = await nvd._get_json(client, "https://nvd.example/api", {}, {}, no_sleep)
    assert data == {"vulnerabilities": []} and len(calls) == 3


async def test_an_interrupted_first_download_resumes_where_it_stopped(db):
    async def no_sleep(_):
        pass

    settings = Settings(_env_file=None, nvd_min_year=2018, nvd_api_key="k")
    now = datetime(2024, 1, 20, tzinfo=UTC)

    # Run 1: the first date window succeeds, then NVD keeps answering 522.
    calls = []

    def flaky(request: httpx.Request) -> httpx.Response:
        calls.append(dict(request.url.params))
        return httpx.Response(200, json=NVD_SAMPLE) if len(calls) == 1 else httpx.Response(522)

    async with httpx.AsyncClient(transport=httpx.MockTransport(flaky)) as client:
        with pytest.raises(httpx.HTTPStatusError):
            await sync.sync_nvd(db, settings, client, now=now, sleep=no_sleep)
    assert await count(db, "cves") == 3
    second_window_start = sorted({c["pubStartDate"] for c in calls})[1]
    async with db.begin() as conn:
        meta = (await conn.execute(text("SELECT meta FROM sync_jobs WHERE status = 'failed'"))).scalar_one()
    assert meta["resume_from"].startswith(second_window_start[:10])  # the window that failed, not the first one

    # Run 2: continues from that window instead of downloading 2018 again.
    seen = []

    def healthy(request: httpx.Request) -> httpx.Response:
        seen.append(dict(request.url.params))
        return httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})

    async with httpx.AsyncClient(transport=httpx.MockTransport(healthy)) as client:
        await sync.sync_nvd(db, settings, client, now=now, sleep=no_sleep)
    assert seen[0]["pubStartDate"].startswith(second_window_start[:10])
    assert await count(db, "cves") == 3

    # Once it has succeeded, later runs are incremental as before.
    seen.clear()
    async with httpx.AsyncClient(transport=httpx.MockTransport(healthy)) as client:
        await sync.sync_nvd(db, settings, client, now=datetime(2024, 1, 21, tzinfo=UTC), sleep=no_sleep)
    assert all("lastModStartDate" in r for r in seen)


async def test_resume_is_ignored_when_the_cve_tables_were_cleared(db):
    async def no_sleep(_):
        pass

    settings = Settings(_env_file=None, nvd_min_year=2018, nvd_api_key="k")
    now = datetime(2024, 1, 20, tzinfo=UTC)
    calls = []

    def flaky(request: httpx.Request) -> httpx.Response:
        calls.append(dict(request.url.params))
        return httpx.Response(200, json=NVD_SAMPLE) if len(calls) == 1 else httpx.Response(522)

    async with httpx.AsyncClient(transport=httpx.MockTransport(flaky)) as client:
        with pytest.raises(httpx.HTTPStatusError):
            await sync.sync_nvd(db, settings, client, now=now, sleep=no_sleep)
    async with db.begin() as conn:
        await conn.execute(text("TRUNCATE cves CASCADE"))  # someone emptied the CVE data

    seen = []

    def healthy(request: httpx.Request) -> httpx.Response:
        seen.append(dict(request.url.params))
        return httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})

    async with httpx.AsyncClient(transport=httpx.MockTransport(healthy)) as client:
        await sync.sync_nvd(db, settings, client, now=now, sleep=no_sleep)
    assert seen[0]["pubStartDate"].startswith("2018-01-01")  # starts over, nothing skipped


async def test_vacuum_after_sync_runs_outside_a_transaction(db):
    await sync.vacuum_feed_tables(db)  # would raise "VACUUM cannot run inside a transaction block"
