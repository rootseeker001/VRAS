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
| Signup or reset email never arrives | Supabase built-in mailer only reaches team addresses at a low rate | Configure custom SMTP (see LAUNCH.md step 2) |
| Reset link says "expired or already used" | Links work once and last 1 hour; mail scanners sometimes open them first | Request a new link; if it keeps happening, check the Redirect URLs list in Supabase includes `/reset-password` |
| Sync stops with "database too large" | Size guard at `DB_SIZE_LIMIT_MB=480` | Upgrade Supabase, or raise `NVD_MIN_YEAR` (fewer years of CVEs) and re-sync |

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
Files in `server/migrations/` run in order (001..009). Apply new ones in the Supabase SQL editor, then deploy the code that needs them. Applied so far: 001-009.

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

Failures never break a request: a refused send is logged (`SMTP e-mail failed ...`) and the alert is still stored. If invitations do not arrive, check the Render logs for that line first; an expired or revoked app password is the usual cause. Rotate by creating a new app password and updating Render and GitHub.

## Two-factor sign-in
Users turn it on themselves. Once on, the API refuses password-only sessions (401 `MFA_REQUIRED`) so a stolen password is not enough. If someone loses their phone: Supabase, Authentication, Users, open the user, remove the factor.

## Where the docs are
- In the repo: `docs/LAUNCH.md`, `docs/RUNBOOK.md`, `docs/USER_GUIDE.md`.
- In the claude.ai Project "Building a product from scratch".
- Customers see only the Help page inside the dashboard. The launch checklist and runbook are for operators and are deliberately not published on the site.

## Rotating secrets
Change the value in Render (or GitHub Actions secrets), then redeploy. To revoke one machine: delete it in the dashboard (its agent token stops working immediately).
