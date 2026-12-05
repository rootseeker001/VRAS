# VRAS launch checklist

Status as of 2026-12-05. Tick items as you finish them.

## Live services
| Piece | Where | Notes |
|---|---|---|
| API | https://vras-api.onrender.com (Render web service `vras-api`) | Free plan: sleeps after ~15 min idle, first request takes ~30 s |
| Dashboard | https://vras-dashboard.onrender.com (Render static site) | |
| Database + login | Supabase project `bwajhoagzfddgzmqduts` | Free plan: 500 MB, we stop syncing at 480 MB |
| Daily feed sync | GitHub Actions `sync-feeds.yml` | NVD, EPSS, CISA KEV, Debian + Ubuntu fix data |

## Done
- [x] Agent (Linux, Windows code written), API, dashboard deployed
- [x] Risk scoring, source-package grouping, distro backport filter, CISA KEV
- [x] Same hostname allowed on several machines, machine rename, OS filter, serial numbers
- [x] Dependencies upgraded; `pip-audit` and `npm audit` clean
- [x] Per-IP throttling for failed logins and registrations, security headers on every API response
- [x] Live end-to-end test on the real API (register two machines with one hostname, inventory, scoring)
- [x] SPA fallback page (`404.html`) so refreshing `/machines` works on any static host

## Done and verified on 2026-12-05
- [x] Phase 5 code pushed; API and dashboard both live on commit `35f322e`
- [x] Test data from the live end-to-end test deleted from the database
- [x] Render rewrite rule `/*` -> `/index.html` saved on the dashboard site
- [x] Supabase Site URL is the dashboard address; Redirect URLs list the dashboard and its `/reset-password` page
- [x] API env: `CORS_ORIGINS` is correct (checked from the dashboard origin); `APP_ENV` is set
- [x] Password reset: "Forgot password?" on sign-in, `/reset-password` page, "Change password" in the sidebar
- [x] In-app Help page (user guide) in the sidebar

## Phase 6 (2026-12-05): done
- [x] Team management: invite by e-mail, roles, remove/leave, "last admin" protection (Settings, Team)
- [x] Owner console (rawwork001@gmail.com is the owner): all clients, plan and machine limits, suspend/reactivate
- [x] Audit log, data export, organization deletion (Settings)
- [x] Stale-machine warning (2+ days without a report) on Machines, Overview, Report and digest
- [x] Weekly summary e-mail (GitHub workflow `weekly-digest.yml`) and print/PDF Report page
- [x] Two-factor sign-in (authenticator app), enforced by the API once a user turns it on
- [x] Terms and Privacy pages (draft: have them reviewed before you take paying clients)
- [x] Migration 009 applied to the live database
- Paid plans are managed by hand in the Owner console until Phase 7 billing is switched on (below)

## Phase 7 (2026-12-05): built, waiting for your Paddle account
- [x] Billing with Paddle (merchant of record): Free plan (5 machines) and Pro (50 machines), monthly and yearly. Subscription page (sidebar): plan, usage, **Upgrade to Pro** (Paddle checkout window), **Manage billing** (Paddle portal: card, invoices, cancel). Signed webhooks set the plan automatically; failed cards keep Pro while Paddle retries and e-mail the admins; cancellation returns the organization to Free at period end. Owner console shows each organization's billing status.
- [x] Migration 010 applied to the live database
- [x] Windows agent release pipeline: versioned `.exe`, release workflow with checksums and build attestation, installer that downloads and verifies, `-UpdateOnly` and `-Uninstall`; CI now runs the built program on Windows and Linux runners
- Not done: payment keys (yours), code-signing certificate (costs money), a per-machine or per-seat price, free trial

## Done on 2026-12-05 (by you, checked)
- [x] E-mail: Supabase custom SMTP on the Gmail account; GitHub secrets `SMTP_*`; Render `SMTP_*` (the weekly summary arrived in an inbox; password reset works)
- [x] Two-factor on the owner account; old `admin@admin.com` user removed; `VITE_CONTACT_EMAIL` set
- [x] Terms and Privacy accepted as a starting point

## Only you can do (in this order)
1. **Push `vras-phase7.zip`** (unzip in the repo root, `git add -A`, commit, push). It contains everything since `vras-phase6b`. Migration 010 is already applied, so the new code starts cleanly. Wait for both Render deploys to show Live and for CI and Agent CI to go green (Agent CI now builds and runs the Windows `.exe` on a Windows runner).
2. **Publish the first agent release**: `git tag agent-v0.2.0` then `git push origin agent-v0.2.0`; wait for the *Agent release* workflow and check the release has `vras-agent.exe`, `install.ps1`, `SHA256SUMS`. The dashboard's Windows command downloads from this release, so it does not work until the first release exists.
3. **Run the Windows installer once on a real Windows machine** (a spare PC or VM): Machines, Add machine, Windows, run the command in an elevated PowerShell. Confirm the machine and its packages arrive, then try `install.ps1 -UpdateOnly` and `-Uninstall`.
4. **Billing (Paddle)**: follow *Billing, one-time setup* in the runbook. Start in the Paddle **sandbox** (fake cards, no verification needed): product and two prices, API key, client token, webhook destination, then set the six `PADDLE_*` variables on Render. Test a full upgrade, cancel and downgrade. Later open a live Paddle account (identity/business verification and Paddle's approval), repeat with live values and make one small real purchase. Paddle takes a fee per sale, so price Pro above your costs.
5. **Upgrade the Render API to Starter** when the product is ready (payment only you can make). It removes the ~30 s cold start **and** unblocks outgoing SMTP: on the free plan Render blocks ports 25/465/587, so invitation and alert e-mails sent by the API fail until you upgrade. After upgrading, send a test invite.
6. **Database size**: the free 500 MB is nearly used (~440 MB). Upgrade Supabase to Pro before real customers (a payment only you can make). Pro also enables leaked-password protection (Authentication, Sign In / Providers, Email).
7. **Before charging anyone**: have a lawyer review `/terms` and `/privacy` and adjust them to your company details. Consider a code-signing certificate for the Windows agent (see `agent/README.md`).

## Known limits (be upfront with users)
- Only CVEs published 2023 or later are matched (`NVD_MIN_YEAR=2023`).
- The "already patched by your distro" filter covers Debian, Ubuntu and Kali only. Red Hat family and Windows use plain version matching.
- The risk score saturates at 100, so many different CVEs can share the top score.
- No server-side PDF export (the Report page prints to PDF from the browser; CSV export exists).
- Without a domain, e-mail goes out from a Gmail account (about 500 a day, sender is the Gmail address, may land in spam).
- One paid plan (Pro), flat per organization, monthly or yearly; no free trial; upgrades between prices happen in Paddle's portal.
- The Windows `.exe` is not code-signed (see `agent/README.md`), so SmartScreen may warn.
- Free-tier limits above.

## Before each release
```
cd server && pytest -q && cd ../agent && pytest -q
ruff check server/            # CI pins ruff 0.6.9
cd dashboard && npm test && npm run lint && npm run build
cd server && python -m app.export_openapi --check
```
