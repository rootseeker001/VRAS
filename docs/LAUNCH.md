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

## Only you can do (in this order)
1. **Push the password-reset update** (`vras-phase5b.zip`: unzip in the repo root, `git add -A`, commit, push) and wait for both Render deploys to show Live.
2. **Custom email (SMTP)**. Supabase's built-in mailer only delivers to a few team addresses at a very low rate, so signup confirmations and reset links will not reach normal users. Supabase, Authentication, Emails, SMTP Settings: enable custom SMTP with Resend (host `smtp.resend.com`, port 465, user `resend`, password = your Resend API key, sender on a domain you verified). Type the key yourself; never paste it in chat. Then test: request a reset on the sign-in page and follow the link.
3. **Database size**: the free 500 MB is nearly used (~440 MB). Upgrade Supabase to Pro before real customers (a payment only you can make). Pro also enables leaked-password protection (Authentication, Sign In / Providers, Email).
4. **No more cold starts**: upgrade the Render API to Starter (payment only you can make). On the free plan the first visit after idle takes ~30 s.
5. **Windows agent**: run the Windows installer once on a real Windows machine and confirm packages arrive.
6. Remove the old `admin@admin.com` test user (Supabase, Authentication, Users).

## Known limits (be upfront with users)
- Only CVEs published 2023 or later are matched (`NVD_MIN_YEAR=2023`).
- The "already patched by your distro" filter covers Debian, Ubuntu and Kali only. Red Hat family and Windows use plain version matching.
- The risk score saturates at 100, so many different CVEs can share the top score.
- No password reset page and no PDF export yet (CSV export exists).
- Free-tier limits above.

## Before each release
```
cd server && pytest -q && cd ../agent && pytest -q
ruff check server/            # CI pins ruff 0.6.9
cd dashboard && npm test && npm run lint && npm run build
cd server && python -m app.export_openapi --check
```
