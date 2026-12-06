# VRAS sprint plan: closing the gaps that matter (3 weeks)

Written 2026-12-06. Everything below is built on the current code: FastAPI + SQLAlchemy `text()` SQL, Postgres (Supabase), the hourly inventory agent, the React dashboard. No architecture change.

## What the code already has (so we do not rebuild it)

- `risk_daily_counts` already stores one row per organization per day (open findings by severity). The Overview trend chart reads it. So a trend exists; what is **missing** is per-finding history.
- Findings are **deleted** when they stop matching: the inventory ingest removes packages that are gone from the latest report, and the delete cascades to `risk_scores`; `process_agent` also deletes open or acknowledged findings that no longer match. A fixed vulnerability therefore leaves no trace, so time-to-fix and "what we closed" cannot be reported today. This is the main blocker for the evidence report (Feature 3).
- `risk_scores` has `resolved_at` (set only by a person), `computed_at` (refreshed on every run) and no `first_seen_at`.
- Multi-organization membership and an organization switcher already exist (`me.orgs`, `selectOrg` in the layout); the owner console already runs the cross-organization query, but only for the platform owner.
- CISA KEV was stored only as an `exploit_references` row (source `cisa_kev`); the due date and ransomware flag were not kept. Feature 2 adds `kev_catalog` for them.
- The agent has Linux (dpkg, rpm, pip, npm) and Windows (registry, WMI) collectors. There is **no macOS collector**, although the OS filter lists macOS.

## Order, by impact against effort

| # | Feature | Impact | Effort | Why this order |
|---|---|---|---|---|
| 1 | Fixed version, install command, advisory link | High | 2 to 3 days (**done**) | Turns "vulnerable" into "update to X"; everything else builds on it |
| 2 | "Fix this week" action list (Actions page) | Highest | 4 to 5 days (**done**) | The reason to open VRAS every Monday; needs Feature 1 and KEV details |
| 3 | Evidence and SLA report (finding history, policy, PDF-ready page) | High for insurers and clients | 5 to 6 days | Needs finding history first; sells the product to the person who signs |
| 4 | MSP all-clients page + Slack/Teams alerts | High for MSPs, medium otherwise | 4 days | Reuses the owner-console query; webhooks are table stakes |
| Later | Red Hat family fix data, OSV.dev for pip/npm, macOS agent, Windows missing-patch check | Medium | each 1 to 2 weeks | Real gaps, but not what decides the first 10 customers |

Week 1: 1 (done) and 2. Week 2: 3. Week 3: 4, plus quality work (false-positive review on real machines) and the public site.

---

## Feature 1: fixed version and remediation (built)

- **Agent:** nothing new. The agent already sends name, version, source package, source version and install source.
- **Data sources:** (a) the Debian and Ubuntu trackers already in `distro_fixes`: the exact package version that fixed a CVE in the machine's release; (b) NVD `version_end_excluding` already in `cpe_matches`: "affected before X", so X is the upstream fix. Highest end wins when several ranges match; no version is named if a matching range has no "before X" end. The distro version beats the upstream one.
- **Database:** migration `011_fix_versions.sql`: `risk_scores.fixed_version`, `risk_scores.fix_source` (`distro` or `upstream`), with checks that both are set together. The install command is built on read, not stored.
- **Code:** `matcher.upstream_fixes`, `distro.fixed_version`, `pipeline._pick_fix` (stored on every upsert), `services/remediation.py` (command builder with strict name patterns; URL filter), `/risks` returns `fixed_version`, `fix_source`, `fix_command`, `advisory_url`.
- **UI (Risks):** a Fix column ("≥ version"), and a "How to fix" panel in the expanded row (version, what the number means, copy-ready command, advisory link). CSV export gains `fixed_version` and `fix_command`.
- **Limit:** pre-2023 CVEs are not in the data; Red Hat family and Windows get the upstream version only; a command is a hint to read before running.

---

## Feature 2: "Fix this week" action list (week 1)

**Status: built (phase 8b).** Differences from the sketch below: grouping is done in Python (`app/services/actions.py`) over one query instead of one big SQL `GROUP BY`, so the target version can be the highest across a package's findings and distro/upstream versions are never mixed; no-fix packages are returned in a separate `no_fix` list.

**Goal.** Collapse thousands of findings into a short list of updates, each with its payoff.

- **Agent:** nothing.
- **Backend / data.**
  - New table `kev_catalog (cve_id PK, name, date_added, due_date, ransomware boolean)`, filled by the existing KEV sync (`feeds/kev.py` already downloads the JSON; extend `parse_kev` to keep `dueDate`, `dateAdded`, `knownRansomwareCampaignUse` and store them next to the `exploit_references` row). Migration `012_kev_catalog.sql`.
  - New endpoint `GET /api/v1/actions`: group open findings by (package source name, installed version, fixed version, fix source) across the organization's machines. For each group return: package, installed version, target version, number of machines, number of findings cleared, worst severity, count of KEV findings, earliest KEV due date, highest score, the command (reuse `remediation.fix_command`) and the list of machine ids. Order by: KEV first, then highest score, then machines. Groups with no known fixed version are listed separately ("no fix released").
  - "Risk removed" figure: sum of final scores in the group divided by the sum over all open findings (shown as a percentage).
  - SQL sketch (no new tables beyond `kev_catalog`): `SELECT COALESCE(p.source_package,p.name), COALESCE(p.source_version,p.version), r.fixed_version, r.fix_source, count(DISTINCT r.agent_id), count(*), max(r.final_score), min(k.due_date) FROM risk_scores r JOIN installed_packages p ... LEFT JOIN kev_catalog k ON k.cve_id = r.cve_id WHERE r.org_id=:o AND r.status='open' GROUP BY 1,2,3,4`.
- **UI.** New sidebar page **Actions** (between Risks and Machines). A card per action: "Update OpenSSL to 3.0.14 or later on 6 machines: clears 19 findings, 2 on CISA's list (due 12 Dec)". Copy command button, link to the filtered Risks view (`/risks?search=openssl`). Top bar: "Doing these 5 actions removes 71% of open risk." Export as CSV and print (reuse the Report print styles). Overview gets a "Top 3 actions" card linking here.
- **Tests.** Grouping across machines, KEV ordering, groups without a fixed version, organizations never see each other's data.

## Feature 3: evidence and SLA report (week 2)

**Goal.** Something an insurer or client accepts as proof: coverage, cadence, response times.

- **Agent:** nothing new for the report itself. (The agent's hourly check-in time, `agents.last_seen_at`, already proves cadence; keep a daily "machines reporting" count.)
- **Database, migration `013_history.sql`:**
  1. `finding_history (id, org_id, agent_id, cve_id, package_name, package_version, severity_label, final_score, first_seen_at, closed_at, closed_reason CHECK IN ('fixed','removed','resolved_by_user','false_positive'), was_kev boolean, fixed_version)`. Written by the pipeline: insert when a finding is first created; when a finding disappears (the two delete paths in `pipeline.process_agent` and `ingest_inventory`), set `closed_at` and the reason **before** deleting. Without this, history cannot exist, so build this first and ship it early (history cannot be backfilled).
  2. `org_policies (org_id PK, kev_days int default 7, critical_days int default 14, high_days int default 30, medium_days int default 90)`.
  3. `coverage_daily (org_id, day, machines_total, machines_reporting)` written by the existing `refresh_daily_counts` call site.
- **Backend:** `GET /api/v1/report/evidence?days=90`: open findings past SLA, median and 90th-percentile days to fix by severity, findings closed in the period, KEV findings and how fast they were closed, coverage (machines reporting in the last 24 hours), scanning cadence, and the audit-log entries for status changes. `PUT /api/v1/org/policy` (admin only; audit-logged).
- **UI.** Extend **Report**: a policy block, SLA breach table, trend (`risk_daily_counts` plus closed per week), coverage line, "Generated on ... for ... (organization) covering 90 days". Print stylesheet already exists; add CSV. Settings gets an "SLA policy" section (admins).
- **Not claimed:** this is evidence of what VRAS observed, not a compliance certification.

## Feature 4: MSP all-clients page and chat alerts (week 3)

- **Agent:** nothing.
- **Backend:** `GET /api/v1/clients`: for every organization the signed-in user belongs to, return open critical and KEV counts, stale machines, last report time, SLA breaches (once Feature 3 exists) and plan. This is the owner console's query (`routers/admin.py`) with `WHERE org_id IN (the user's orgs)` instead of all organizations. Roles still apply per organization.
- **Alerts:** table `alert_rules` gains `webhook_url TEXT` (migration `014_webhooks.sql`); `notifier.send_webhook` posts the same digest as JSON to a Slack or Teams incoming webhook. Rules: only `https://` URLs, 5-second timeout, no redirects to private addresses (block 127.0.0.0/8, 10/8, 172.16/12, 192.168/16, 169.254/16 after DNS resolution, to avoid server-side request forgery), the URL is shown masked after saving, alert failures never break ingestion (same pattern as e-mail).
- **UI.** A **Clients** page (visible when the user belongs to two or more organizations), a table with a row per client linking into that client (`selectOrg` then Risks); Alerts page gets a "Slack / Teams webhook" field and a "Send test" button.
- **Billing note.** Pricing is per organization today; MSPs with many small clients need pooled billing (a later change). Until then run MSPs on the *enterprise* plan by hand in the owner console.

## Later (not in this sprint)

- **Red Hat family fix data** (RHEL, Alma, Rocky): not backport-aware today. Use the distro errata feeds; follow the `distro_fixes` pattern with a new `distro` value (migration extends the CHECK) and an `rpm` branch in `distro.drop_fixed`. Check each feed's current format before building.
- **OSV.dev** for pip and npm: free, no key; its records list explicit `fixed` versions per ecosystem, which is better than NVD CPE ranges for language packages. Query by (ecosystem, name, version) in batches for the machine's pip/npm packages.
- **macOS agent:** a new collector (`system_profiler SPApplicationsDataType -json`, `pkgutil`, Homebrew list), a macOS installer (launchd) and a matcher path; 1 to 2 weeks. Until it exists, remove macOS from the OS filter so the dashboard does not promise it.
- **Windows missing-patch detection:** the registry collector already reads update entries (KB numbers); matching them against Microsoft's update data is a separate project and must be tested on real machines first.

## Definition of done for every feature

Server tests (including the real-database tests), ruff 0.6.9, `export_openapi --check`, dashboard tests, type check, lint and build all green; migration applied to the live database before the code is pushed (columns are additive and nullable); docs updated (`RUNBOOK`, `USER_GUIDE`, `LAUNCH`).
