# VRAS launch checklist

Status as of 2026-12-04. Tick items as you finish them.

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
- Not built: payment/billing (needs your payment provider account and decisions; plans and limits are managed by hand in the Owner console until then)

## Only you can do (in this order)
1. **Push `vras-phase6.zip`** (unzip in the repo root, `git add -A`, commit, push) and wait for both Render deploys to show Live. Then set up e-mail (see *E-mail* in the runbook): with no domain, use a Gmail account + app password via the `SMTP_*` settings (Render env vars and GitHub Actions secrets `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`); with a domain, use Resend (`RESEND_API_KEY`, `ALERT_FROM_EMAIL`). Run the *Weekly digest* workflow once by hand to test.
2. **Custom e-mail for sign-up and password reset (Supabase SMTP)**. Supabase's built-in mailer only delivers to a few team addresses at a very low rate, so confirmations and reset links will not reach normal users. Supabase, Authentication, Emails, SMTP Settings: enable custom SMTP. Without a domain use Gmail: host `smtp.gmail.com`, port `587`, user = the full Gmail address, password = a Google *app password*, sender = that Gmail address, name `VRAS`. With a verified domain use Resend (host `smtp.resend.com`, port `465`, user `resend`, password = API key). Type the password yourself; never paste it in chat. Then test: request a reset on the sign-in page with an address that is not on your Supabase team and follow the link (check spam).
3. **Database size**: the free 500 MB is nearly used (~440 MB). Upgrade Supabase to Pro before real customers (a payment only you can make). Pro also enables leaked-password protection (Authentication, Sign In / Providers, Email).
4. **No more cold starts**: upgrade the Render API to Starter (payment only you can make). On the free plan the first visit after idle takes ~30 s.
5. **Windows agent**: run the Windows installer once on a real Windows machine and confirm packages arrive.
6. Remove the old `admin@admin.com` test user (Supabase, Authentication, Users).
7. **Terms and Privacy**: read `/terms` and `/privacy`, adjust to your company details, and set `VITE_CONTACT_EMAIL` on the Render dashboard site (Environment) so a contact address shows. Have a lawyer review before charging anyone.
8. **Billing**: decide how you will charge (Stripe, Paddle, bank transfer). Until then plan and limits are set by hand in the Owner console.
9. Turn on two-factor for your own owner account (Settings, My security).

## Known limits (be upfront with users)
- Only CVEs published 2023 or later are matched (`NVD_MIN_YEAR=2023`).
- The "already patched by your distro" filter covers Debian, Ubuntu and Kali only. Red Hat family and Windows use plain version matching.
- The risk score saturates at 100, so many different CVEs can share the top score.
- No server-side PDF export (the Report page prints to PDF from the browser; CSV export exists).
- Without a domain, e-mail goes out from a Gmail account (about 500 a day, sender is the Gmail address, may land in spam).
- Free-tier limits above.

## Before each release
```
cd server && pytest -q && cd ../agent && pytest -q
ruff check server/            # CI pins ruff 0.6.9
cd dashboard && npm test && npm run lint && npm run build
cd server && python -m app.export_openapi --check
```
