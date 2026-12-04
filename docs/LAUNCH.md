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

## Only you can do (in this order)
1. **Push the Phase 5 zip** (`git add -A`, commit, push) and wait for Render to redeploy API and dashboard. CI must be green.
2. **Delete the test data** left by the live test. In the Supabase SQL editor run:
   ```sql
   delete from public.organizations where slug = 'zz-e2e-test-20261204';
   ```
   (cascades to its two machines, packages, findings and tokens).
3. **Render, dashboard site, Redirects/Rewrites**: add a rule Source `/*`, Destination `/index.html`, Action **Rewrite**. (Not required any more thanks to `404.html`, but it gives clean 200 responses.)
4. **Supabase, Authentication, URL Configuration**: Site URL `https://vras-dashboard.onrender.com`; add the same address under Redirect URLs. Without this, signup confirmation links point at localhost.
5. **Check the API environment** in Render has `CORS_ORIGINS=https://vras-dashboard.onrender.com` and `ENVIRONMENT=production`.
6. **Email**: Supabase's built-in mailer allows only a few signup emails per hour. Before inviting users, set up custom SMTP (Resend) in Supabase, Authentication, SMTP settings. Type the key yourself; never paste it in chat.
7. **Database size**: the free 500 MB is nearly used (~440 MB). Before real customers, upgrade Supabase to Pro (a payment only you can make). Pro also enables leaked-password protection (Authentication, Providers, Email).
8. **No more cold starts**: upgrade the Render API to the Starter plan (payment only you can make). Until then the first dashboard visit after idle time is slow.
9. **Windows agent**: run the Windows installer once on a real Windows machine and confirm the machine shows up with packages.
10. Create a real admin account yourself and remove the old `admin@admin.com` test user (Supabase, Authentication, Users).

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
