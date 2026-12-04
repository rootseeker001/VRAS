# VRAS server (Phase 3)

FastAPI + PostgreSQL (Supabase). Receives package inventories from agents, matches them
against CVE data, scores every finding and serves the dashboard.

```
agent --POST /inventory--> API --> match (CPE) --> score --> risk_scores --> dashboard / alerts
                                        ^
        daily sync: NVD (CVEs) + EPSS + ExploitDB + CISA KEV (public exploits)
                       + Debian/Ubuntu security trackers (which CVEs are already fixed)
```

## Risk score

```
final_score = min(100, cvss * 7  +  epss * 200  +  (10 if a public exploit exists else 0))
```

`cvss` is 0-10 (v3.1, else v3.0, else v2), `epss` is 0-1. Severity: **CRITICAL >= 80, HIGH >= 60,
MEDIUM >= 30, else LOW**. Weights and cut-offs are environment variables (`W_CVSS`, `W_EPSS`,
`W_EXPLOIT`, `SEV_*`), so you can tune them without code changes. Note the score saturates at 100:
a CVSS 10 with EPSS above ~0.6 is already capped.

## Run it locally

```bash
cd server
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
cp .env.example .env                                     # then fill in DATABASE_URL etc.
uvicorn app.main:app --reload                            # http://localhost:8000/docs
```

Never commit `.env`. Real secrets live only in Render's environment settings and GitHub secrets.

## Database

* `docs/schema.sql` is the baseline. Later changes are in `server/migrations/` (`002_phase3.sql`,
  `003_fk_indexes.sql`). Apply them in order; they are already applied to the live Supabase project.
* The API connects with a normal Postgres connection (it bypasses Row Level Security, so **every
  query in the code filters by `org_id`** - and the tests check tenant isolation).
* Use the Supabase **session pooler** connection string for `DATABASE_URL` (Render and GitHub
  Actions cannot reach the IPv6-only direct host). The code disables prepared-statement caching for
  pooler URLs automatically.
* Size: the free tier is 500 MB. Only vulnerable application/OS CPE matches are stored (no raw NVD JSON),
  CVEs start at `NVD_MIN_YEAR` (default 2023; measured at about 2-2.7 KB per CVE including indexes, so a 2018 start would not fit the free tier), EPSS keeps `EPSS_KEEP_DAYS` days (default 1).

## Feeds

```bash
python -m app.cli sync all            # NVD + EPSS + ExploitDB + KEV + Debian + Ubuntu, then re-score
python -m app.cli sync kev            # one feed only (also: debian, ubuntu, epss, exploitdb)
python -m app.cli sync nvd --full     # re-download all CVEs (the first run does this automatically)
python -m app.cli rescore
```

`.github/workflows/sync-feeds.yml` runs `sync all` daily. Add repository secrets `DATABASE_URL`
and (recommended, free) `NVD_API_KEY`; without a key NVD allows only 5 requests / 30 s so the first
sync takes much longer. Optional: `RESEND_API_KEY` + `ALERT_FROM_EMAIL` for alert emails.

### Distro cross-check and grouping

* **Grouping**: Debian/Ubuntu/RPM binary packages built from one source (`libssl3`, `libssl-dev`,
  `openssl` ...) are matched once, as the source package, so one bug is one finding per machine.
* **Back-port filter**: `distro_fixes` holds what the Debian security tracker and Ubuntu's OSV
  records say is fixed, per release. A finding is dropped only when the tracker explicitly says the
  installed version is fixed (or the release is not affected); anything unknown stays. Matching
  uses the machine's `/etc/os-release` (Kali/rolling is checked against sid, forky, trixie).
  Only rows whose CVE NVD lists under a product name the matcher would look up are stored (a few
  thousand rows instead of ~90,000 a year), so the table stays small.
* **Ubuntu data** comes from the git repo `canonical/ubuntu-security-notices` (`osv/cve/<year>`).
  Set `UBUNTU_OSV_DIR` to a checkout; the GitHub workflow does this with a sparse clone.
* **CISA KEV**: every CVE on the Known Exploited list counts as "public exploit" (+10) and is
  stored as source `cisa_kev`. The downloader falls back to the `cisagov/kev-data` GitHub mirror.

## Tests

```bash
cd server && pytest            # needs a PostgreSQL it can create databases on
```

Set `TEST_ADMIN_URL` (default `postgresql://postgres@127.0.0.1:54329/postgres`). The suite builds a
fresh `vras_test` database from `docs/schema.sql` + migrations. Without a reachable Postgres the
database tests are skipped locally and **fail** in CI. `docs/api.yaml` is generated:
`python -m app.export_openapi` (a test fails if it is stale).

## Layout

| Path | What |
| --- | --- |
| `app/routers/` | agents (register, inventory), dashboard (summary, risks, machines), alerts, orgs |
| `app/services/pipeline.py` | ingest inventory, match, score, upsert findings, alerts |
| `app/services/matcher.py`, `cpe.py`, `versions.py` | package -> CVE matching |
| `app/services/feeds/` | NVD, EPSS, ExploitDB, KEV, Debian/Ubuntu fix-data downloaders and parsers |
| `app/services/distro.py` | OS detection and "already fixed by the distro" filter |
| `app/security.py`, `deps.py` | tokens (SHA-256 hashed), Supabase JWT, roles |
| `app/worker.py` | optional Celery (off by default; the API uses FastAPI background tasks) |

## Known limits (be honest with customers)

* **Distro back-ports**: Debian/Ubuntu are cross-checked against their security trackers (above).
  RHEL/Rocky/Alma/SUSE and Windows are not yet, so some findings there are false positives. Users can
  mark them `false_positive`; that survives re-scans. Ubuntu Pro/ESM-only fixes are ignored.
* **Windows matching is weak**: software names in the registry rarely match CPE names.
* NVD conditions of the form "AND running on ..." are ignored (matching is by product + version range).
* "Public exploit" comes from ExploitDB and CISA KEV. Only CVEs from `NVD_MIN_YEAR` on are stored,
  so older KEV entries (e.g. Log4Shell, 2021) are never detected.
* About 15,000 recent CVEs have no CVSS score yet (NVD has not analysed them), so they are scored
  from EPSS and the exploit flag only.

## Measured on real data (December 2026)

First full sync from 2023: 225,700 CVEs, 850,000 CPE matches, 225,000 EPSS scores, about 3,000
exploit references = **445 MB** of the 500 MB free tier, about 13 minutes of NVD downloading with an
API key. That leaves little room: upgrade the Supabase plan (or raise `NVD_MIN_YEAR` to 2024) before
adding many customers. The sync runs `VACUUM` and rebuilds the churned indexes (`REINDEX`) itself afterwards (without that, the EPSS/CPE indexes grew ~35 MB in a day) and stops at `DB_SIZE_LIMIT_MB`.
Interrupted first downloads resume from the date window that failed.
