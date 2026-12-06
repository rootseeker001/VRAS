# VRAS runbook

## Where things live
- Code: github.com/rootseeker001/VRAS. Pushing to `main` redeploys Render automatically.
- Secrets: only in Render environment variables and GitHub Actions secrets. Never in the repo.
- Health: `GET /health` (process) and `GET /health/db` (database). Both public.

## Symptoms and fixes
| Symptom | Likely cause | Fix |
|---|---|---|
| Dashboard spins for ~30 s, then works | Render free plan woke up | Normal. Starter plan removes it |
| Dashboard shows "Network error" everywhere | API down or `CORS_ORIGINS` wrong | Open `/health`; check Render logs; check `CORS_ORIGINS` equals the dashboard URL exactly (no trailing slash) |
| Everything returns 401 after a while | Supabase JWT secret/URL env changed | Check `SUPABASE_URL` and JWT settings in Render match the Supabase project |
| 429 "Too many requests" | Per-IP throttle (30 failed logins / 5 min, 60 registrations / 10 min) | Wait for `Retry-After` seconds, or raise `RATE_LIMIT_*` env vars |
| Agent says `HTTP 401 Invalid or revoked agent token` | Machine was deleted in dashboard | Create a new install token and reinstall the agent |
| Agent says `Invalid or expired org token` | Install tokens are single use and last 24 h | Make a new one |
| New findings never appear | Daily sync failed or matching not run | See "Feed sync" below |
| Invitation or alert e-mail never arrives; Render log says `SMTP e-mail failed ... Network is unreachable` | Render **free** web services block outbound SMTP (ports 25/465/587) since Sept 2025 | Upgrade `vras-api` to a paid instance (Starter), or send through an HTTPS e-mail API (Resend, needs a verified domain). Until then an invited person still sees the invite after signing in with that e-mail |
| Signup or reset email never arrives | Supabase built-in mailer only reaches team addresses at a low rate | Configure custom SMTP (see LAUNCH.md step 2) |
| Reset link says "expired or already used" | Links work once and last 1 hour; mail scanners sometimes open them first | Request a new link; if it keeps happening, check the Redirect URLs list in Supabase includes `/reset-password` |
| Customer paid but the plan did not change | Webhook not arriving or rejected | Paddle, Developer tools, Notifications, open the destination, Logs: look for failed deliveries. Then `select event_type, outcome, received_at from paddle_events order by received_at desc limit 20;` (see Billing below) |
| Webhook log shows 400 `BAD_SIGNATURE` | `PADDLE_WEBHOOK_SECRET` does not belong to that destination, or sandbox and live secrets are mixed | Copy the secret from the same destination Paddle is calling, update Render, redeploy, then *Resend* the failed event in Paddle |
| Upgrade button says online payment is not switched on | `PADDLE_API_KEY` or both price ids missing on `vras-api` | Set them (see Billing), redeploy |
| Checkout window does not open | `PADDLE_CLIENT_TOKEN` or `PADDLE_ENV` wrong, domain not approved in live, or an ad blocker | Check the browser console; sandbox tokens start `test_`, live tokens `live_` |
| Sync stops with "database too large" | Size guard at `DB_SIZE_LIMIT_MB=480` | Upgrade Supabase, or raise `NVD_MIN_YEAR` (fewer years of CVEs) and re-sync |

## Webhook alerts
`webhook_endpoints` (migration 015) holds each organization's Slack, Teams, Discord or generic JSON destinations (max 10). **The address is a secret** (anyone holding a Slack or Discord webhook URL can post to the channel): the table has row level security on and no policy, so the dashboard login and the Supabase REST API cannot read it; the VRAS API masks it in everything it returns and it is left out of *Download my data*.
- **When messages go out.** New findings: at the end of processing a machine report (and of the daily rescore), once per endpoint per run, worst first, up to 10 listed. "Machine stopped reporting": `python -m app.cli check-stale`, a step in the daily *Sync vulnerability feeds* workflow (runs even if the sync fails). It announces a machine once per silent period (`agents.stale_alert_for` remembers which `last_seen_at` was announced), ignores machines silent for more than 30 days, and retries the next day if every endpoint failed.
- **Safety rules for the outgoing request** (`app/services/webhooks.py`): https and port 443 only; no user:password; host name required (no IP addresses); the name is looked up at send time and every address must be public (private, loopback, link-local, carrier-grade NAT, multicast, reserved and IPv4-in-IPv6 forms are refused); the connection goes to that checked address with the certificate verified against the real name; redirects are never followed; 5 second limit; at most 2 KB of the reply is read. Machine names and package names in messages are stripped of control characters and cut; Slack text is escaped and Discord mentions are disabled so a hostname cannot ping a channel.
- **When one fails.** The dashboard shows the last error and the failures in a row; nothing is retried within the same run and a failure never blocks the machine's report. Common errors: *The receiver answered HTTP 404/410* (webhook deleted at the chat tool: delete and re-add), *security certificate is not valid*, *points inside a private network*, *No answer within 5 seconds*.
- **Render free plan:** webhooks work (they are HTTPS, not SMTP). The API may be asleep, so alerts for a report are sent when that report is processed.
Check: `select name, kind, is_active, last_ok_at, last_error, failures from webhook_endpoints order by created_at;`

## Remediation deadlines and evidence report
`sla_policies` (migration 016) holds one row per organization with the days allowed to fix a finding by severity and for CISA-listed ones (defaults 7 / 30 / 90 / 180 and 14; each 1 to 730; critical <= high <= medium <= low). No row means the defaults. Everyone in the organization can read it; admins change it (`PUT /sla`, audited as `sla.update`; `DELETE /sla` goes back to the defaults).
- **The report** (`GET /reports/remediation?days=&group_id=`, code in `app/services/sla.py`) reads `finding_history` only; it is computed on request, nothing is stored. A finding's deadline is its first-seen time plus the days for its severity, or the CISA days if shorter. For open findings the CISA status is read live; for closed ones it is the status recorded when they closed.
- **Time to fix** counts findings closed as `fixed` or `resolved`, and only those with a measured first-seen time. Rows backfilled when history began have `first_seen_estimated = true` (a lower bound) and are left out of time-to-fix and on-time figures, but still count as open or breached. False positives, "no longer matches" and "machine removed" are shown separately. Median and 90th percentile are exact (`percentile_cont`).
- **CSV**: `GET /reports/remediation/export` returns up to 50,000 rows (open now plus closed in the period); the dashboard builds the file.
- If the figures look wrong, check: `select closed_reason, first_seen_estimated, count(*) from finding_history group by 1,2;`

## Hardware inventory and end of support
`machine_hardware` (migration 018) holds one row per machine: OS name, build and edition, manufacturer, model, serial number, processor, memory, disks, network card addresses, uptime and "restart pending". It comes from the `system` block of the agent's hourly report (agent 0.3.0 or newer; older agents simply have no row). Row level security is on with no policy, the row is deleted with the machine, and it is part of *Download my data*. Fields the agent could not read are left out and the server keeps the last known value, so one failed read never erases data.
- **What the agent reads** (read-only, no extra programs): Linux `/sys/class/dmi/id`, `/proc/cpuinfo`, `/proc/meminfo`, `/proc/mounts` plus `statvfs`, `/sys/class/net` (physical cards only), `/proc/uptime`, and the `reboot-required` marker file (Debian and Ubuntu only; Red Hat family systems show "cannot tell"). Windows: one PowerShell CIM query (`Win32_OperatingSystem`, `ComputerSystem`, `BIOS`, `Processor`, `LogicalDisk`, `NetworkAdapter`) plus the registry for the edition, build revision and pending-restart markers. Serial numbers on Linux are usually readable by root only, which is how the agent runs. A hardware failure never stops the package upload.
- **End of support** is worked out when the machine list is read, from `app/services/lifecycle.py`: a table bundled with the code (Ubuntu LTS, Debian, RHEL and clones, CentOS, Windows 10, Windows 11 by build and edition, Windows Server), **last checked against endoflife.date on 2026-12-06** (`CHECKED_ON` in the file). Status is `ended`, `ending_soon` (within 180 days) or `supported`; systems not in the table show nothing. **Review the table every few months and whenever a new release appears** (edit the dates, run `pytest tests/test_hardware.py`, deploy). Nothing calls the internet at run time, in keeping with the zero-paid-dependencies rule.
- **Check**: `select a.hostname, h.model, h.cpu_model, h.ram_mb, h.updated_at from machine_hardware h join agents a on a.id = h.agent_id order by h.updated_at desc limit 10;`. Empty after an agent update means the machine has not reported since the update (it reports hourly). To see exactly what an agent would send: `vras-agent run --dry-run` (the output has a `system` block).
- **Windows collector** was written against Microsoft's documented classes and tested with captured sample output, not on a live Windows machine yet: test it on a real PC (see LAUNCH) before relying on it.

## Missing updates (Linux and Windows)
`machine_update_checks` and `pending_updates` (migration 019) hold what each machine's package manager says is waiting (agent 0.4.0 or newer). The check row says "this agent looked at <time> with apt/dnf/yum"; its absence means the agent does not report updates (older agent, or no supported package manager), which is different from "nothing pending" (a check row and no update rows). Both tables have row level security on and no policy, are deleted with the machine, and are part of *Download my data* (`pending_updates`).
- **What the agent runs** (read-only, English locale): `apt list --upgradable` on Debian, Ubuntu and Kali (it never runs `apt update`, so the answer is as fresh as the machine's own package-list refresh, normally daily); `dnf` or `yum -q --cacheonly check-update` on the Red Hat family, falling back to the normal `check-update` when there is no cache (which may refresh repository metadata, as for any admin command), then `--security` to flag security updates. Exit code 100 from dnf/yum means "updates available", not an error. A failed command sends no `updates` block, so the server keeps the last answer instead of recording a false "nothing pending".
- **Security flags**: apt: the update comes from a `*-security` suite. dnf/yum: it is in the `--security` list (vendor advisory data). If that query fails the agent says `security_known = false` and the dashboard says it cannot tell, instead of showing zero. CentOS Stream publishes no advisory data, so its updates are never flagged.
- **Linking to findings** (`app/services/updates.py`): an update is said to *clear* a finding only when the finding has a **distro** fixed version (Debian and Ubuntu tracker data) and the update's version is at or above it. Anything else on the same package is only counted as *related*, because NVD's upstream version numbers and a vendor's package numbers are different schemes and are never compared. Red Hat family machines therefore show "related" only until roadmap item 12 (Red Hat fix data) is built.
- **Storage**: at most 1,000 updates per machine (security first; the true totals are kept). The list is rewritten only when its digest changes, so an hourly report of an unchanged list only moves `checked_at`.
- **Check** (Windows rows too): `select a.hostname, c.manager, c.total, c.security_total, c.security_known, c.checked_at from machine_update_checks c join agents a on a.id = c.agent_id order by c.checked_at desc limit 10;`. To see exactly what an agent would send: `sudo vras-agent run --dry-run` (the output has an `updates` block).
- **Windows (migration 021, agent 0.5.0, manager `wua`)**: one PowerShell call (`agent/windows/collectors/updates.py`) uses `Microsoft.Update.Session` to search `IsInstalled=0 and IsHidden=0 and Type='Software'`: read-only, nothing is downloaded, installed or hidden (a test asserts the script contains none of those calls). The search contacts the machine's own update source (Microsoft or a WSUS server) and can take a minute, so the agent asks **at most every 6 hours** (time kept in `last_update_check` next to `agent.json`) and otherwise sends no `updates` block, which makes the server keep its last answer; `--dry-run` always looks. A failed search (offline, Windows Update service stopped) sends nothing and is retried on the next hourly run. Categories *Definition Updates* and *Drivers* are skipped. Stored per update: `name` = KB number (or the title when there is no KB), `title`, `severity` (Microsoft's `MsrcSeverity`), `cve_ids` (Microsoft's `CveIDs`, normalised, at most 50) and `reboot_required`; `is_security` is true for the *Security Updates* category, a severity label or listed CVEs.
- **Linking on Windows**: an update clears a finding only when its `cve_ids` contain that CVE **and** the machine has that finding open (`updates.findings_by_cve`); nothing is inferred from names or dates. VRAS does not yet match CVEs against the Windows operating system itself (only installed programs), so many updates will clear nothing in VRAS's view; the CVE list is still shown. Many updates have an empty `CveIDs` in Windows Update.
- **Not proven yet on real machines**: the parsers are tested with captured sample output of `apt list --upgradable`, `dnf check-update` and the Windows Update JSON; run the dry-run once on a real Debian/Ubuntu and a real Rocky/Alma/RHEL machine (see LAUNCH).

## Saved and scheduled reports
`report_schedules` (migration 017) holds each organization's saved reports (max 20): type (`vulnerabilities`, `machines`, `software`, `remediation`, `hardware`, `updates`), optional group, period (remediation only), frequency (`none`, `daily`, `weekly` with a weekday, `monthly` with a day 1 to 28) and up to 10 recipients. Row level security is on with no policy (recipient addresses are personal data); only the API reads it.
- **Contents** are built by `app/services/reports.py`, one builder per type, shared by the dashboard download, *Send now* and the e-mails. Up to 20,000 rows per file (the dashboard and e-mail say when it is cut). Text cells starting with `= + - @` get a leading quote so a spreadsheet cannot run a machine name as a formula.
- **Sending**: `python -m app.cli send-reports`, run daily at 04:30 UTC by `.github/workflows/scheduled-reports.yml` (also *Run workflow* by hand). A report is due when its schedule matches today's UTC date and `last_sent_on` is not today. A failed send is not marked sent: the reason is shown on the Saved reports page and it is retried the next time the job runs (press *Run workflow* to retry the same day). The job exits with an error, so the run turns red, when any report fails. It needs the same `DATABASE_URL` and `SMTP_*` (or `RESEND_API_KEY`) secrets as the weekly summary.
- **Who can receive**: only people who are members of the organization (checked when saving and again when sending, so someone removed from the team stops getting reports). Suspended organizations are skipped.
- **Groups**: deleting a group deletes the scheduled reports tied to it (they must never quietly widen to the whole fleet).
- **Send now** (admin) sends from the API, so on the Render free plan it fails with a clear reason (SMTP blocked); the scheduled job is unaffected because it runs on GitHub.
- Audit log: `report.create`, `report.update`, `report.delete`, `report.send`. Scheduled sends are not audited (no person acted); `last_sent_on` and `last_error` show them.
Check: `select name, report_type, frequency, is_active, last_sent_on, last_error from report_schedules order by created_at;`

## Google and GitHub sign-in
Free: Supabase social providers. (SAML, Entra ID and Okta need Supabase Pro and are not offered.) The code is already deployed; nothing shows until you switch a provider on, so a half-configured provider never appears as a broken button.
- **Callback URL** for both providers: `https://bwajhoagzfddgzmqduts.supabase.co/auth/v1/callback`.
- **Redirect allow-list**: Supabase, Authentication, URL Configuration: *Site URL* and *Redirect URLs* must contain `https://vras-dashboard.onrender.com` (the sign-in returns there).
- **Google**: Google Cloud Console, APIs and Services, OAuth consent screen (External; app name, support email; scopes `openid`, `email`, `profile`), then Credentials, Create credentials, OAuth client ID, type *Web application*; *Authorized redirect URI* = the callback URL above. Copy the client ID and secret into Supabase, Authentication, Sign In / Providers, Google, enable, save. While the consent screen is in *Testing*, only listed test users can sign in: *Publish app* when ready (basic scopes need no Google review).
- **GitHub**: GitHub, Settings, Developer settings, OAuth Apps, New OAuth App; *Homepage URL* = the dashboard URL, *Authorization callback URL* = the callback URL above. Generate a client secret, copy ID and secret into Supabase, Providers, GitHub, enable, save.
- **Show the buttons**: on the Render static site `vras-dashboard`, Environment, set `VITE_OAUTH_GOOGLE=true` and/or `VITE_OAUTH_GITHUB=true`, then redeploy (they are build-time values). Test each button from a private window.
- **Accounts**: Supabase links identities that share a verified email into one account, so a person who signed up with a password and later uses Google with the same address gets the same account and organizations.
- **Safety rule in the API**: a login whose `user_metadata.email_verified` is explicitly `false` can use VRAS but cannot see or accept/decline invitations (403 `EMAIL_NOT_VERIFIED`), because anyone could put another person's address into a provider. Google and GitHub normally send verified addresses; a GitHub account whose only email is unverified is the usual case. No database change (no migration).
- **Two-factor**: the dashboard's existing step-up applies after a social sign-in too (the API still requires aal2 when a factor is enrolled). Supabase does not offer a way to skip it for social logins.
- **Problems**: *Unsupported provider: provider is not enabled* means the provider is not switched on in Supabase; *redirect_uri_mismatch* means the callback URL in Google/GitHub differs from the one above; returning to the sign-in page with no error usually means the dashboard URL is not in the redirect allow-list.

## API keys
`api_keys` (migration 020) holds each organization's read-only keys (max 20 active). A key is `vras_key_` plus 256 random bits; **only its SHA-256 hash is stored** (like agent tokens), plus the first 13 characters so a person can recognise it. Row level security is on with no policy. The full key is returned once, by `POST /api-keys`, and can never be shown again: a lost key is revoked and replaced.
- **What a key can do** (`app/deps.py`, `API_KEY_ROUTES`): `GET` on `/dashboard/summary`, `/risks` (and one risk), `/actions`, `/machines` (with `/hardware` and `/updates`), `/software` (with `/export` and `/machines`), `/groups`, `/sla`, `/reports/remediation` (and `/export`), `/reports/download`. It acts as a `viewer` of its own organization (the `X-Org-Id` header is ignored). Anything else answers 403 `API_KEY_SCOPE`: every write, people, invitations, the audit log, saved reports (recipient addresses), webhooks, billing, tokens, keys, `/org/export`. **It is an allow-list: a route added later is closed to keys until you add it to `API_KEY_ROUTES` on purpose** (and a test in `tests/test_api_keys.py`).
- **Lifecycle**: optional expiry (30, 90, 180, 365 days or never); revoking sets `revoked_at` and takes effect on the next request; revoked and expired rows stay in the list as a record and do not count towards the limit of 20. `last_used_at` is updated at most every 10 minutes. A key stops working when its organization is suspended and is deleted with the organization. It is **not** tied to the admin who made it: if that person leaves the team, review the list (the creator's e-mail is shown) and revoke what they no longer need.
- **Audit**: `api_key.create` and `api_key.revoke` (with the name, never the key). Individual key requests are not audited (too many); `last_used_at` shows activity. A wrong key is a 401 and counts towards the per-IP failed-login throttle.
- **Check**: `select name, key_prefix, created_by_email, expires_at, last_used_at, revoked_at from api_keys order by created_at desc;`. Revoke one by hand: `update api_keys set revoked_at = now() where id = '...';`. Revoke everything for an organization after a suspected leak: `update api_keys set revoked_at = now() where org_id = '...' and revoked_at is null;`.
- **For customers**: the API reference is `docs/api.yaml` (OpenAPI), regenerated with `python -m app.export_openapi`; the app's Help page explains keys in plain words.

## Machine groups
`machine_groups` and `machine_group_members` (migration 014). A group is a named set of machines; a machine can be in several (so a group doubles as a tag). Admins manage them on the Groups page; everyone can filter by group on Overview, Risks, Actions, Machines, Software and Report (`?group_id=` on the API). Names are unique per organization ignoring case, at most 40 characters, at most 50 groups per organization. Membership rows carry `org_id` and composite foreign keys, so the database itself refuses a group holding another organization's machine. Deleting a group or a machine only removes the membership. Group changes are in the audit log (`group.create`, `group.rename`, `group.members`, `group.delete`) and the groups are part of *Download my data*. The 30-day trend (`risk_daily_counts`) is stored per organization, so it is empty when a group is chosen.
Check: `select g.name, count(m.agent_id) from machine_groups g left join machine_group_members m on m.group_id = g.id group by 1;`

## Finding history
`finding_history` (migration 013) keeps one row per finding for as long as `HISTORY_KEEP_DAYS` (default 400) after it closes: when it was first seen, when and why it closed. It is written by database triggers on `risk_scores`, so every path is covered and no application code has to remember. `closed_reason`: `fixed` (software updated or removed), `resolved` and `false_positive` (a person), `no_longer_matches` (the vulnerability data changed; not a fix), `machine_removed` (machine deleted in VRAS; not a fix). Findings that already existed when the table was created have `first_seen_estimated = true`: their start date is only a lower bound, so reports leave them out of time-to-fix figures. The daily sync (`python -m app.cli sync all`) prunes old closed rows; open findings are never pruned. The history is part of *Download my data* and is deleted with the organization.
Check: `select closed_reason, count(*) from finding_history group by 1;` and `select count(*) from finding_history where closed_at is null;` (equals the number of open or acknowledged findings).
If you ever bulk-load or rebuild `risk_scores`, the triggers still fire; to load without them use `alter table risk_scores disable trigger user;` and re-enable afterwards.

## Fixed versions on findings
Each finding can carry `fixed_version` and `fix_source` (migration 011): `distro` = the exact package version your Debian/Ubuntu release ships the fix in (from the security-tracker data); `upstream` = the end of NVD's affected range ("fixed in 3.0.14"), which is the project's release number and may differ from the vendor's. The install command shown in the dashboard is built when a finding is read (`app/services/remediation.py`) and is only produced for package names that match a strict pattern. Old findings fill in on the next machine report or daily rescore; to force it: `python -m app.cli rescore`. Empty `fixed_version` means NVD gave no end of range (exact version or "up to and including") or the distro has not published a fix.

## Actions page and the CISA KEV catalog
`GET /api/v1/actions` (Actions page, Overview "Fix this first") groups open findings into updates: one package in one installed version, on every machine that has it. The target version is the highest fixed version among the findings, so installing it clears all of them; findings with no known fix stay in the "remaining" count or in the separate "No fix released yet" list. Order: CISA-listed first (earliest due date), then highest score, then most machines. Distro versions (Debian/Ubuntu, exact package version) and upstream versions (NVD) are never compared with each other: the distro version wins.

`kev_catalog` (migration 012) holds CISA's due date, date added and ransomware flag for each KEV CVE. The daily feed sync replaces it wholesale. **Until the first sync after deploying, due dates are empty** (the "exploited in the wild" flag works at once, it comes from `exploit_references`). To fill them straight away: GitHub, Actions, "Sync vulnerability feeds", *Run workflow*. Check: `select count(*), max(due_date) from kev_catalog;` (about 1,500 rows).

## Feed sync
- Workflow: GitHub, Actions, "Sync vulnerability feeds" (daily; can be run by hand with *Run workflow*).
- It pulls NVD, EPSS, CISA KEV, Debian tracker, Ubuntu OSV (sparse clone), then runs `REINDEX` on the two big tables to stop index bloat.
- Failure: open the run log. Most common cause is a missing/expired `DATABASE_URL` or `NVD_API_KEY` secret.
- Check last results: `select * from sync_jobs order by completed_at desc limit 10;`

## Database size
```sql
select pg_size_pretty(pg_database_size(current_database()));
select relname, pg_size_pretty(pg_total_relation_size(oid)) from pg_class
 where relkind='r' and relnamespace='public'::regnamespace order by pg_total_relation_size(oid) desc limit 8;
```
If it grows quickly after a sync, run `REINDEX TABLE epss_scores; REINDEX TABLE cpe_matches;` (the sync does this itself).

## Migrations
Files in `server/migrations/` run in order (001..021). Apply new ones in the Supabase SQL editor, then deploy the code that needs them. Applied so far: 001-021.

## Rolling back a bad deploy
Render, `vras-api`, Events/Deploys, pick the last good deploy, *Rollback*. Database migrations are additive, so older code keeps working.

## Owner console and clients
- Sign in as an owner and open **Owner console** in the sidebar: all organizations, admins, machine counts, open critical findings, last report. You can change a client's plan and machine limit, and **Suspend** or **Reactivate** them (suspended = their people and machines get 403 ORG_SUSPENDED).
- Make someone an owner (SQL editor): `insert into platform_admins (user_id, email) select id, email from auth.users where email = 'person@example.com';` Remove: `delete from platform_admins where email = '...';`
- A client who cannot get in because the only admin left: add an admin by SQL: `update org_members set role='admin' where org_id='...' and email='...';`
- Every change you make as owner appears in that client's audit log as "plan or limits changed by the VRAS owner".
- Client asks to delete their data: they can do it themselves (Settings, Organization); or run `delete from organizations where id = '...';` (cascades).

## Weekly summary e-mail
`weekly-digest.yml` (GitHub Actions, Mondays 04:00 UTC) runs `python -m app.cli digest`. It needs the repository secrets `DATABASE_URL` plus the e-mail secrets (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`, or `RESEND_API_KEY` and `ALERT_FROM_EMAIL`; same as the daily sync) and optionally the variable `DASHBOARD_URL`. Test it with *Run workflow*. No e-mail configured: it logs and sends nothing.

## E-mail

Two kinds of e-mail leave the system, through two different senders:

| What | Sent by | Configured in |
|---|---|---|
| Sign-up confirmation, password reset | Supabase Auth | Supabase → Authentication → Emails → SMTP Settings |
| Alerts, team invitations, weekly summary | The VRAS API / GitHub Actions | `SMTP_*` (or `RESEND_API_KEY`) env vars on Render + GitHub secrets |

**No domain yet (Gmail).** Create a dedicated Gmail account, turn on 2-Step Verification, create an *app password* (myaccount.google.com/apppasswords) and use it as the SMTP password. Settings: host `smtp.gmail.com`, port `587`, user = the full Gmail address, from = `VRAS <that address>`. Gmail allows about 500 messages a day on a personal account and always rewrites the sender to the account itself.

**With a domain.** Verify it at Resend and set `RESEND_API_KEY` + `ALERT_FROM_EMAIL`, or point `SMTP_*` at any provider. When `SMTP_HOST` is set it wins over Resend.

**Render free plan cannot send SMTP.** Render blocks outbound SMTP ports (25, 465, 587) on free web services; ports 465 and 587 work on any paid instance (port 25 never). So on the free plan the API's own e-mails (invitations, alerts) fail with `[Errno 101] Network is unreachable`, while Supabase's sign-up/reset e-mails and the GitHub Actions jobs (daily sync, weekly summary) are unaffected because they do not run on Render. The invite itself is still created: the person signs in or signs up with the invited address and sees it as a pending invite. Fix: upgrade `vras-api` to Starter.

Failures never break a request: a refused send is logged (`SMTP e-mail failed ...`) and the alert is still stored. If invitations do not arrive, check the Render logs for that line first; an expired or revoked app password is the usual cause. Rotate by creating a new app password and updating Render and GitHub.

## Billing (Paddle)
**How it works.** Paddle is the merchant of record: it takes the card, charges and remits tax, issues invoices and handles refunds and card retries. VRAS stores only the organization's plan, limits and Paddle ids (migration 010). Upgrade: the dashboard asks the API to create a Paddle transaction for the organization (the organization id travels in Paddle's `custom_data`), then opens Paddle's checkout window. Paddle then calls `POST /api/v1/billing/webhook` (signed); the API verifies the signature, ignores repeats and out-of-date events, and sets the plan: *active / trialing / past_due* = Pro (`PLAN_PRO_MACHINES`, default 50 machines); *canceled / paused* = Free (`PLAN_FREE_MACHINES`, default 5). A failed card keeps Pro while Paddle retries; admins get an e-mail on `past_due` and when the subscription ends. Organizations on the hand-managed *enterprise* plan are never changed by Paddle, and cannot check out.

**One-time setup (do it in the Paddle sandbox first, then repeat for live).**
1. Create the account: sandbox at sandbox-login.paddle.com/signup; live at paddle.com (needs business/identity verification, a website with pricing, terms and privacy pages, and a payout bank account; Paddle decides approval).
2. Catalog, Products: create *VRAS Pro* with two recurring prices, monthly and yearly. Copy the two price ids (`pri_...`).
3. Developer tools, Authentication: create a **server API key** (`pdl_...`) and a **client-side token** (`test_...` in sandbox, `live_...` in live).
4. Developer tools, Notifications, New destination: URL `https://vras-api.onrender.com/api/v1/billing/webhook`, tick all *subscription.* events. Copy the destination's **secret key** (`pdl_ntfset_...`).
5. Checkout, Checkout settings: set the **default payment link** to the dashboard URL (`https://vras-dashboard.onrender.com`) and, for live, get the domain approved.
6. Supabase: apply `server/migrations/010_billing.sql` (SQL editor) before deploying the code.
7. Render, `vras-api`, Environment: `PADDLE_ENV` (`sandbox` or `live`), `PADDLE_API_KEY`, `PADDLE_WEBHOOK_SECRET`, `PADDLE_CLIENT_TOKEN`, `PADDLE_PRICE_PRO_MONTHLY`, `PADDLE_PRICE_PRO_YEARLY`. Type secrets yourself; never paste them in chat. Redeploy.
8. Test in sandbox with a Paddle test card (Paddle docs: *Test payment methods*): upgrade, check the Subscription page shows Pro, open *Manage billing*, cancel, and watch the plan return to Free at the end of the period. In Paddle's sandbox you can also *Cancel immediately* to see the downgrade.
9. Going live: repeat steps 2 to 5 in the live account, switch the six `PADDLE_*` env vars to live values (`PADDLE_ENV=live`), redeploy, and make one small real purchase with your own card, then refund it in Paddle.

**Day to day.**
- Who is paying: Owner console shows each organization's plan and billing status; Paddle's dashboard shows money, invoices, refunds and failed payments.
- Look at recent webhooks: `select event_type, outcome, received_at from paddle_events order by received_at desc limit 20;` An outcome beginning `applied` changed a plan; `duplicate`, `ignored: ...` are harmless. After fixing a problem, use *Resend* on the failed event in Paddle's notification log.
- One organization: `select plan, max_agents, billing_status, billing_interval, billing_period_end, billing_cancel_at, paddle_subscription_id from organizations where id = '...';`
- Give an organization Pro for free or a custom deal: set plan and machine limit in the Owner console (use *enterprise* so a card subscription never overrides it).
- Refunds: do them in Paddle. A refund alone does not end the subscription; cancel it in Paddle too if that is what you want.
- Over the limit after a downgrade: machines are never deleted; the organization just cannot add more until it is under the Free limit.
- Limits of this first version: one paid plan (Pro) with monthly and yearly prices, flat per organization (not per machine), no free trial, no coupons in the app (Paddle discounts work in its checkout), upgrades between prices happen in Paddle's portal.

## Releasing the agent (Windows and Linux)
The agent is published as a GitHub Release so new installs and updates always download a build that was made in a clean environment and checked.
1. Change `__version__` in `agent/shared/version.py` (for example `0.2.1`), commit and push to `main`; wait for CI to be green.
2. Tag and push: `git tag agent-v0.2.1` then `git push origin agent-v0.2.1`. The *Agent release* workflow tests, builds both binaries on their own OS, runs each one (`--version`, then a real `run --dry-run`), writes `SHA256SUMS`, records a GitHub build attestation and publishes the release. It refuses to run if the tag and `version.py` disagree.
3. Check the release page lists `vras-agent.exe`, `vras-agent-linux`, `install.ps1`, `install.sh`, `SHA256SUMS`.
4. New Windows installs (the dashboard command) use `releases/latest`; existing machines update with `install.ps1 -UpdateOnly` (add `-Version 0.2.1` to pin).
5. Verify a download yourself: `gh attestation verify vras-agent.exe --repo rootseeker001/VRAS`, or compare `Get-FileHash vras-agent.exe` with `SHA256SUMS`.
Windows warnings: the `.exe` is not code-signed yet, so SmartScreen can show "unknown publisher". Real fix = an Authenticode certificate; see the *Windows code signing* note in `agent/README.md`.

## Two-factor sign-in
Users turn it on themselves. Once on, the API refuses password-only sessions (401 `MFA_REQUIRED`) so a stolen password is not enough. If someone loses their phone: Supabase, Authentication, Users, open the user, remove the factor.

## Where the docs are
- In the repo: `docs/LAUNCH.md`, `docs/RUNBOOK.md`, `docs/USER_GUIDE.md`.
- In the claude.ai Project "Building a product from scratch".
- Customers see only the Help page inside the dashboard. The launch checklist and runbook are for operators and are deliberately not published on the site.

## Rotating secrets
Change the value in Render (or GitHub Actions secrets), then redeploy. To revoke one machine: delete it in the dashboard (its agent token stops working immediately).
