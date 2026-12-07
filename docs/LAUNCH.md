# VRAS launch checklist

Status as of 2026-12-06. Tick items as you finish them.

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

## Phase 8 (in progress): competitive gap closing
- [x] 8a: fixed version, install command and advisory link on every finding (Risks, click a row); migration 011 applied to the live database. See `docs/SPRINT.md`.
- [x] 8b: **Actions** page (and "Fix this first" on Overview): findings grouped into updates, CISA-listed first with due dates, share of risk removed; migration 012 (`kev_catalog`) applied to the live database. After deploying, run *Sync vulnerability feeds* once so CISA due dates fill in.
- [x] 8c (roadmap item 1): **finding history** recorded from now on (first seen, closed, why); migration 013 applied to the live database. No screen yet: the evidence report (roadmap item 5) reads it. Included in *Download my data*.
- [x] 8d (roadmap item 2): **Software** page: every program and version across all machines, search ("openssl 3.0.2"), filters, which machines, CSV export. No migration.
- [x] 8e (roadmap item 3): **Groups** page; filter Overview, Risks, Actions, Machines, Software and Report by group; migration 014 applied to the live database.
- [x] 8f (roadmap item 4): **webhook alerts** to Slack, Teams, Discord or any JSON address (Alerts page): new findings by severity, new CISA-listed findings, machines that stopped reporting; safe against requests into private networks; migration 015 applied to the live database. The daily sync workflow gained a *check-stale* step.
- [x] 8g (roadmap item 5): **remediation deadlines and evidence report** on the Report page: days allowed per severity (admins can change them), open findings past deadline, time to fix (median and 90th percentile), share fixed on time, week-by-week opened and fixed, CSV export; migration 016 applied to the live database.
- [x] 8h (roadmap item 6): **Saved reports** page: download four report types as CSV (open vulnerabilities, machines, software, remediation), save them, and have them e-mailed daily, weekly or monthly to people in your organization (a new daily GitHub workflow *Scheduled reports*); migration 017 applied to the live database.
- [x] 8i (roadmap item 7): **hardware and end of support**: the agent (new version 0.3.0) reports manufacturer, model, serial, processor, memory, disks, network card addresses, uptime and restart needed; a **Details** view on Machines; red/amber end-of-support labels for Ubuntu, Debian, Red Hat family, Windows 10/11 and Windows Server; a fifth saved report, *Hardware and end-of-support*; migration 018 applied to the live database.
- [x] 8j (roadmap item 8): **missing updates on Linux**: the agent (new version 0.4.0) reads the updates waiting in apt, dnf or yum (read-only, nothing installed or refreshed by VRAS); an **Updates** column and a waiting-updates list on Machines, Details (security updates first, and which open findings each update is known to fix); a sixth saved report, *Missing updates*; migration 019 applied to the live database.
- [x] 8k (roadmap item 9): **read-only API keys** (Settings, API keys, admins only): a key lets a script or tool read machines, findings, software, actions, groups, deadlines and reports without a password; it cannot change anything or see people, billing or settings; shown once, stored as a hash, optional expiry, revocable, audit-logged; migration 020 applied to the live database. No agent change.
- [x] 8l (roadmap item 10): **Google and GitHub sign-in**: "Continue with Google / GitHub" on the sign-in page (shown only when switched on); logins whose email the provider has not verified cannot claim invitations; no migration, no agent change. **Needs your one-time provider setup** (see the push step below).
- [x] 8m (roadmap item 11): **missing updates on Windows**: the agent (new version 0.5.0) asks the built-in Windows Update Agent what is waiting (read-only, about every 6 hours); Details shows title, KB, Microsoft severity, restart needed and the CVEs Microsoft lists, and which open findings an update clears; the *Missing updates* report covers Windows too; migration 021 applied to the live database. **Written from Microsoft's documented interface and tested with sample output only: it must be tried on a real Windows PC** (see step 2).
- [x] 8n (roadmap item 12): **Red Hat family fix data**: RHEL, AlmaLinux, Rocky Linux and CentOS Stream (8 and newer) machines no longer list findings the vendor already fixed, and the Actions page, *How to fix* and waiting-update links use the vendor's package build; from the free AlmaLinux and Rocky errata that OSV.dev republishes; the daily sync downloads them; migration 022 applied to the live database. No agent change. **It works only after the next *Sync vulnerability feeds* run** (see step 1).
- [x] 8o (roadmap item 13): **job channel and Linux "update now"**: an admin ticks waiting updates in Machines, Details and asks for them (or a preview that changes nothing); the request waits for approval on the new **Jobs** page (a second admin when the organization has two or more); the machine, if its owner opted in with `sudo vras-agent allow-jobs`, upgrades only those packages (never a new kernel, never a restart, never a removal) and reports versions and output. Jobs are signed (Ed25519) and the agent checks signature, machine and expiry; agent 0.6.0; migration 023 applied to the live database. **Switched off until you set `JOB_SIGNING_KEY` and a machine opts in; tested with scripted apt/dnf output only: try it on a spare Linux machine first** (see step 1c).
- [x] 8p (roadmap item 14): **Windows patch install**: on a Windows machine that opted in (`install.ps1 -AllowJobs`, agent 0.7.0), Machines, Details lists waiting Windows updates (KB numbers) and apps winget can upgrade; an admin ticks one kind, the request is approved on the Jobs page like a Linux one, and the machine installs exactly those updates (Windows Update Agent) or upgrades exactly those apps (`winget upgrade --id ... --exact`), never restarting. **Also fixes a bug: the 0.5.0 and 0.6.0 `.exe` did not report waiting Windows updates** (the entry point left the collector out), so skip those versions. Migration 024 applied to the live database. **Untested on a real Windows PC: do the step 1d test first.**
- [ ] Next roadmap items: see `docs/ROADMAP.md`.

## Done on 2026-12-05 (by you, checked)
- [x] E-mail: Supabase custom SMTP on the Gmail account; GitHub secrets `SMTP_*`; Render `SMTP_*` (the weekly summary arrived in an inbox; password reset works)
- [x] Two-factor on the owner account; old `admin@admin.com` user removed; `VITE_CONTACT_EMAIL` set
- [x] Terms and Privacy accepted as a starting point

## Done by you on 2026-12-06
- [x] `vras-phase7` and `vras-phase7b` pushed and live; first agent release `agent-v0.2.0` published (installer, `.exe`, Linux binary, checksums)

## Only you can do (in this order)
1. **Run the first sync for 8n** (`vras-phase8n.zip` is pushed and changed the `Sync vulnerability feeds` workflow; migrations 021 and 022 are already applied). In GitHub, Actions, run **Sync vulnerability feeds** once with *Run workflow* and open the log: the step *Fetch Red Hat family errata* should finish without a warning and the sync should print `rhel: N fix records`. If it warns that the download failed, send me the log line. Any Rocky, Alma or RHEL machine then loses its already-fixed findings after the rescore at the end of that run. **Then set up the Google and GitHub sign-in providers** (about 20 minutes, all free; nothing changes for users until you do). Follow *Google and GitHub sign-in* in the runbook: create the Google OAuth client and the GitHub OAuth app (callback `https://bwajhoagzfddgzmqduts.supabase.co/auth/v1/callback`), enable both in Supabase (Authentication, Sign In / Providers), add the dashboard URL to the redirect allow-list, then set `VITE_OAUTH_GOOGLE=true` and `VITE_OAUTH_GITHUB=true` on the Render static site and redeploy. Test from a private window: sign in with each, and check that a sign-in with an address you were invited with shows the invitation. Keep the client secrets out of chat and the repository.
1c. **Update-now (8o)**: push `vras-phase8o.zip` (unzip in the repo root, `git add -A`, commit, push; no workflow file changes; migration 023 is already applied). Nothing changes for anyone until you do both of these:
   - **Make the signing key** on your own computer, in the `server` folder with the server's Python packages installed: `python -m app.cli gen-job-key`. It prints a line `JOB_SIGNING_KEY=...`. Put that value into Render (the `vras-api` service, Environment, new variable `JOB_SIGNING_KEY`) and save; Render redeploys. **Keep it out of chat, the repository and screenshots**: anyone who has it can order machines that opted in to run an update. If it is ever lost or leaked, make a new one, set it, and run `sudo vras-agent allow-jobs` again on each machine (they pin the old key until then, and refuse jobs signed with the new one).
   - **Opt a test machine in** (a spare Linux VM running Debian, Ubuntu or the Red Hat family, with agent 0.6.0 or newer: see step 2): `sudo vras-agent allow-jobs`. It prints the fingerprint of the key it pinned and starts a timer (`systemctl list-timers vras-agent-jobs.timer`). Within about 10 minutes Machines, Details shows an **Update now** box with tick boxes. Or install fresh with `sudo VRAS_SERVER=... VRAS_ORG_TOKEN=... ./install.sh --allow-jobs ./vras-agent`.
   - **Try it, safest first**: tick one waiting package and press **Preview only**: the Jobs page should show a result within about 5 minutes that says what *would* be upgraded and changes nothing. Then tick a small package (not the kernel or `libc6`), press **Update selected now**, approve it on the Jobs page, and watch it finish (versions before and after, output). Also try a package set that pulls in a new kernel: it must be refused with "Nothing was changed". Opt out again with `sudo vras-agent allow-jobs --revoke`.
   - **Things to tell me if they happen**: a job stuck in *Approved* for more than 10 minutes (look at `journalctl -u vras-agent-jobs` on the machine), a refusal you did not expect, or an apt/dnf plan the agent could not read (the Jobs result shows the first lines).
1d. **Windows update-now (8p)**: push `vras-phase8p.zip` (migration 024 is already applied; no workflow changes). Then publish agent 0.7.0 (step 2) and test on a **spare Windows 10/11 PC or VM** (not your main machine), in an elevated PowerShell:
   - Update the agent: `.\install.ps1 -UpdateOnly -Version 0.7.0` (or a fresh install). Run `vras-agent.exe run --dry-run` and check the `updates` block now exists (`"manager": "wua"`) and, if winget is installed and something is upgradable, shows items with `"repo": "winget"`. Compare with `winget upgrade` typed by hand. **If the winget items are missing or wrong, send me the output of `winget upgrade` on that PC** (the table reader has only been tested on samples).
   - Opt in: `.\install.ps1 -AllowJobs`. It runs `vras-agent.exe allow-jobs`, pins the key and creates the scheduled task **VRAS Agent Jobs** (`Get-ScheduledTask 'VRAS Agent Jobs'`). By running it you agree, on that PC's behalf, to winget's package and source agreements for the upgrades VRAS will be asked to run. Undo with `.\install.ps1 -RevokeJobs`.
   - Try, safest first: in Machines, Details tick one waiting **Windows update** and press **Preview only** (Jobs page should show "Would install ..."); then a real install of a small update; then a small **app** (not your browser while you use it) with Preview, then for real. Check the result lists the outcome per item and says whether a restart is needed (VRAS never restarts it).
   - Tell me if: a job stays *Approved* for more than 10 minutes, Windows Update says "not waiting" for an update you can see in Settings, an update is refused as needing input or a licence you did not expect, or winget fails under SYSTEM (the Jobs result shows the exit code). winget running as SYSTEM sees only apps installed for the whole machine, not per-user apps: that is a known limit.
1b. **Test the 8k API keys** (8k is pushed). 8a to 8k are already pushed; migrations 011 to 020 are already applied. After it is live, check it end to end: Settings, API keys, create a key (90 days), copy it, and from any terminal run `curl -H "Authorization: Bearer <key>" https://vras-api.onrender.com/api/v1/machines` (you should get your machines as JSON). Try a write with the same key (`curl -X POST ... /api/v1/groups`): it must answer 403 `API_KEY_SCOPE`. Then Revoke the key and repeat the first call: 401. Never paste a real key into chat or a public repository.
2. **Publish the agent** (still open if you have not done it): `git tag agent-v0.7.0` and `git push origin agent-v0.7.0` (the *Agent release* workflow builds the `.exe`, the Linux binary and the checksums). Version 0.7.0 includes the hardware report of 0.3.0, the Linux updates of 0.4.0, the Windows updates of 0.5.0, the update-now channel of 0.6.0 (Linux) and update-now for Windows (off until a machine opts in), so skip any older tag you have not made (0.5.0 and 0.6.0 built a Windows `.exe` that did not report waiting updates). Update each machine with the same install command or `install.ps1 -UpdateOnly -Version 0.7.0`. Until a machine updates, Machines shows a dash in the Updates column and Details says no hardware or updates were reported (end-of-support labels already work for Linux machines). **Test on a real Linux machine of each family** (a Debian or Ubuntu one and a Rocky, Alma or RHEL one): run `sudo vras-agent run --dry-run` and check the `updates` block lists what `apt list --upgradable` (or `dnf check-update`) shows, with security ones flagged. **Test the Windows collectors on a real PC** (an elevated PowerShell): `vras-agent.exe run --dry-run`, check the `system` block (model, serial, RAM, disks, edition) and the new `updates` block (`"manager": "wua"`; compare with Settings, Windows Update, which updates it says are waiting; the search can take a minute or two). If `updates` is missing, run it with `-v` and send me the log line. Drivers and Defender definition updates are left out on purpose. To try 8h (Saved reports) once 8i is live: open **Saved reports**, create a report, tick yourself as recipient, choose *Every day*. The e-mail goes out at the next 04:30 UTC run, or press *Run workflow* on *Scheduled reports* in GitHub, Actions to send at once. The workflow uses the same `SMTP_*` secrets as the weekly summary. *Send now* in the dashboard sends from the API, so it needs Render Starter (SMTP is blocked on the free plan); the scheduled e-mails do not.
3. **Run the Windows installer once on a real Windows machine** (a spare PC or VM): Machines, Add machine, Windows, run the command in an elevated PowerShell. Confirm the machine and its packages arrive, then try `install.ps1 -UpdateOnly` and `-Uninstall`.
4. **Billing (Paddle)**: follow *Billing (Paddle)* in the runbook. Start in the Paddle **sandbox** (fake cards, no verification needed): product and two prices, API key, client token, webhook destination, then set the six `PADDLE_*` variables on Render. Test a full upgrade, cancel and downgrade. Later open a live Paddle account (identity/business verification and Paddle's approval), repeat with live values and make one small real purchase. Paddle takes a fee per sale, so price Pro above your costs.
5. **Upgrade the Render API to Starter** when the product is ready (payment only you can make). It removes the ~30 s cold start **and** unblocks outgoing SMTP: on the free plan Render blocks ports 25/465/587, so invitation and alert e-mails sent by the API fail until you upgrade. After upgrading, send a test invite.
6. **Database size**: the free 500 MB is nearly used (~450 MB). Upgrade Supabase to Pro before real customers (a payment only you can make). Pro also enables leaked-password protection (Authentication, Sign In / Providers, Email).
7. **Before charging anyone**: have a lawyer review `/terms` and `/privacy` and adjust them to your company details. Consider a code-signing certificate for the Windows agent (see `agent/README.md`).

## Known limits (be upfront with users)
- Only CVEs published 2023 or later are matched (`NVD_MIN_YEAR=2023`).
- The "already patched by your distro" filter covers Debian, Ubuntu, Kali and the Red Hat family from version 8 on (RHEL, AlmaLinux, Rocky Linux, CentOS Stream). Windows, CentOS 7 and older, Oracle Linux, Amazon Linux, Fedora and SUSE use plain version matching. Red Hat family data comes from the AlmaLinux and Rocky errata, not Red Hat's own feed.
- The risk score saturates at 100, so many different CVEs can share the top score.
- No server-side PDF export (the Report page prints to PDF from the browser; CSV export exists).
- Without a domain, e-mail goes out from a Gmail account (about 500 a day, sender is the Gmail address, may land in spam).
- One paid plan (Pro), flat per organization, monthly or yearly; no free trial; upgrades between prices happen in Paddle's portal.
- End-of-support dates come from a table bundled with VRAS (last checked 2026-12-06); it needs a review every few months. Hardware details need agent 0.3.0 or newer, and waiting updates agent 0.4.0 or newer on Linux and 0.5.0 or newer on Windows (Windows updates are asked about every 6 hours and clear a finding only when Microsoft lists its CVE). Waiting updates are only as fresh as the machine's own package-list refresh: VRAS never runs `apt update`.
- Update-now (8o, Windows in 8p) only upgrades packages that are already installed (on Windows: installs the Windows updates you tick and upgrades apps winget already lists; it never installs a new app): it refuses a plan that would install anything new (so new kernels are never installed this way), remove or downgrade anything, or touch more than 50 packages; it never restarts the machine; one request at a time per machine; at most 20 packages per request. It is off for a machine until someone on that machine runs `sudo vras-agent allow-jobs`, and off for the whole server until `JOB_SIGNING_KEY` is set. A machine only learns of a request at its next 5-minute check, so "now" means within about 5 to 10 minutes. On Windows it skips updates that need someone to answer a question or accept a licence, sees only machine-wide apps (not per-user ones), and winget's table is read in English only.
- The Windows `.exe` is not code-signed (see `agent/README.md`), so SmartScreen may warn.
- Free-tier limits above.

## Before each release
```
cd server && pytest -q && cd ../agent && pytest -q
ruff check server/            # CI pins ruff 0.6.9
cd dashboard && npm test && npm run lint && npm run build
cd server && python -m app.export_openapi --check
```
