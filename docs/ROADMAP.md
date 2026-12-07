# VRAS roadmap and build rules

Written 2026-12-06. Status: Phase 1 list **approved 2026-12-06**; built one item at a time, in order. Done so far: items 1 to 18, and the read-only half of item 19 (macOS, phase 8u; its "update now" half is phase 8v). Items 11, 14, 15, 16, 17, 18 and 19 still need their first test on a real Windows machine, item 12 its first daily sync, and item 13 its first run on a real Linux machine (see LAUNCH).

## Build rules (locked)

1. **Zero paid dependencies until the full product is ready for launch.** No paid APIs, commercial vulnerability feeds or paid services. Only free and open-source tools, free public data (NVD, CISA KEV, EPSS, OSV.dev, Debian and Ubuntu trackers, distro errata, Microsoft update data) and our own code. Already in use and free: GitHub Actions, Render free plan, Supabase free plan, Paddle sandbox. The paid steps in `LAUNCH.md` (Render Starter, Supabase Pro, live Paddle, code-signing certificate, lawyer review) stay at launch time.
2. **Phase 1 = Action1 parity, one item at a time**, easiest and highest impact first. Each item is built, tested and pushed before the next starts.
3. **Phase 2 = market differentiators**, a separate list, started only after Phase 1 is done.

Free-tier limits that shape the order:
- **Database: 500 MB on Supabase free, about 450 MB used.** Every item that stores data must stay small: keep only what we need (fix data for CVEs we track, not whole vendor feeds), and prune old history. Raising `NVD_MIN_YEAR` is the emergency lever.
- **Render free cannot send e-mail (SMTP blocked) and sleeps when idle.** Alerts therefore go out by HTTPS webhook (works on free) and scheduled e-mails by GitHub Actions (already how the weekly summary works).
- **Windows `.exe` is unsigned** until launch; SmartScreen may warn.

## Where VRAS stands against Action1 today

| Area | Action1 | VRAS today |
|---|---|---|
| Software inventory | Hardware and software inventory per endpoint | Packages per machine and an org-wide Software page with search and CSV (done); no hardware data |
| OS coverage | Windows, macOS, Linux (Debian, Ubuntu, Red Hat, SUSE) | Linux (dpkg, rpm, pip, npm), Windows (registry, WMI) and macOS (Homebrew, apps; read-only, phase 8u) |
| Vulnerability assessment | CVEs per endpoint, missing OS and third-party updates | CVE matching from package versions (NVD); "missing update" list for Linux (done), none for Windows; Debian, Ubuntu and Red Hat family backports understood (SUSE not) |
| Prioritization | Severity, CVSS, CISA KEV, ransomware, remediation SLAs | CVSS, EPSS, public exploit, KEV (due date, ransomware) done; no SLAs |
| Remediation guidance | Deploys the fix | Fixed version, copy-ready command, Actions page (done); we do not run anything on machines |
| Patch deployment | Update rings, approvals, schedules, maintenance windows, reboot control, retries | None. The agent only reads |
| Software deployment, scripts, remote desktop | Yes | None |
| Reporting | Built-in and custom reports, scheduled delivery, compliance dashboards, audit trail | Printable Report with remediation deadlines and time-to-fix evidence (done), saved reports as CSV downloads and scheduled e-mails (done), weekly summary, audit log |
| Alerts | Conditions, Slack and Teams | E-mail rules by severity; Slack, Teams, Discord and JSON webhooks for new findings, CISA-listed findings and silent machines (done) |
| Access and admin | RBAC, multi-organization for MSPs, SSO, REST API | Roles, organization switcher, MFA, invites, owner console, read-only API keys, Google and GitHub sign-in (done); no SAML SSO (needs Supabase Pro) |

## Phase 1: Action1 parity checklist (build in this order)

Effort is working days for one person, including tests and docs. "Agent" = needs a new agent release.

| # | Item | Free way to build it | Effort | Agent |
|---|---|---|---|---|
| 1 | **Finding history recorder** (migration 013) **(done, phase 8c)** | New `finding_history` table written by database triggers when a finding appears and when it closes (fixed, resolved, false positive, data change, machine removed). Closed rows pruned after about 400 days. History cannot be backfilled, so this goes first | 1 | no |
| 2 | **Software inventory page** **(done, phase 8d)** | Org-wide view over `installed_packages`: search "where is openssl 3.0.2", count of machines per package and version, CSV export | 1-2 | no |
| 3 | **Machine groups and tags** **(done, phase 8e)** | `machine_groups` plus membership table; filter Risks, Actions, Machines and reports by group. Needed later for update rings | 2 | no |
| 4 | **Webhook alerts** (Slack, Teams, Discord, generic JSON) **(done, phase 8f)** | HTTPS POST from the API (works on Render free). New conditions: new KEV finding, new critical, machine stopped reporting. Block private addresses (SSRF), 5 s timeout, masked URL, "Send test" | 3 | no |
| 5 | **Remediation SLAs and evidence report** **(done, phase 8g)** | Per-organization policy (days to fix by severity and KEV). Breach list, median and 90th-percentile time to fix, coverage and cadence. Uses item 1. Extends the Report page | 4 | no |
| 6 | **Saved and scheduled reports** **(done, phase 8h)** | Report types (vulnerabilities by machine, missing updates, software, SLA) as CSV and print. Schedule through a GitHub Actions cron that e-mails (same path as the weekly summary) | 3 | no |
| 7 | **System and hardware inventory** **(done, phase 8i)** | Agent adds OS build, manufacturer and model, serial, CPU, RAM, disks, MAC, uptime, pending reboot, using the standard library, `/proc`, `/sys` and PowerShell/WMI. End-of-life flag from a bundled table checked against endoflife.date (no run-time calls; review every few months). Needs agent 0.3.0 | 3-4 | yes |
| 8 | **Pending updates on Linux** **(done, phase 8j)** | Agent runs read-only `apt list --upgradable` and `dnf check-update`, marks security updates. Server shows "missing updates" per machine and links them to CVEs | 2-3 | yes |
| 9 | **Read-only API keys** **(done, phase 8k)** | Hashed, per-organization, viewer scope, revocable, audit-logged. OpenAPI (`docs/api.yaml`) is already generated | 2-3 | no |
| 10 | **Google and GitHub sign-in** **(done, phase 8l)** | Supabase social providers (free). SAML, Entra ID and Okta need Supabase Pro, so they are excluded | 1 | no |
| 11 | **Windows missing updates** **(done, phase 8m; needs a real-PC test)** | Agent queries the built-in Windows Update Agent (`Microsoft.Update.Session`, read-only) for uninstalled updates: KB, title, severity, CVE ids. Must be proven on a real Windows machine first | 5-7 | yes |
| 12 | **Red Hat family fix data** **(done, phase 8n; needs a first sync)** | Distro errata for RHEL, Alma, Rocky (public feeds); follow the `distro_fixes` pattern so backported fixes stop showing as vulnerable. Store only CVEs we track. SUSE after | 7-10 | no |
| 13 | **Job channel and Linux "update now"** **(done, phase 8o; needs a real-machine test)** | Agent polls the API (outbound only, no open ports). Signed jobs (Ed25519), allow-listed actions reusing the `remediation` name rules, opt-in per machine (set on the machine at install), admin-only, approval step, dry-run, result report, audit log | 7-10 | yes |
| 14 | **Windows patch install** **(done, phase 8p; needs a real-PC test)** | Same channel, two new job kinds: `install_windows_updates` (named KB numbers, through the Windows Update Agent) and `winget_upgrade` (named winget ids, already-installed apps only). Same signing, opt-in (`install.ps1 -AllowJobs`), approval and expiry rules; a "VRAS Agent Jobs" scheduled task polls every 5 minutes as SYSTEM. Updates that need a user answer or an unaccepted licence are refused; never restarts. Also fixed: the 0.5.0/0.6.0 Windows .exe did not report waiting updates | 7-10 | yes |
| 15 | **Maintenance windows, schedules, reboot control, retries** **(done, phase 8q; needs real-machine tests)** | Windows (whole organization or one group; days, local start time, length, IANA time zone; up to 20) are evaluated by the API: an approved job is signed with a deadline at the end of the next window and the server only hands it to the machine while the window is open (previews and an audited "run now" bypass it). Optional restart after an update that says it needs one: needs the machine's owner to opt in (`allow-jobs --allow-reboot`), runs `shutdown` with a 10 minute warning that can be cancelled. Up to 3 attempts for failures the agent marks temporary (busy package manager, no network, failed download), 30 minutes apart. Needs agent 0.8.0 (migration 025) | 5 | yes |
| 16 | **Policies, auto-approval and update rings** **(done, phase 8r; needs real-machine tests)** | A policy (Policies page) names up to five rings (machine groups, item 3), which updates (security only or all), packages never to touch, restart, retries, and how a roll-out advances: a version goes to the next ring only after the previous ring installed that exact version on at least X% of its machines and a soak time has passed; failures pause it. Evaluated when a machine asks for work (every 15 minutes at most), so nothing new runs on Render free. Requests are ordinary jobs. Automatic approval only for security updates, and with two or more admins a second admin confirms it (again after any edit). A policy asks for a version at most once per machine. No agent change (migration 026) | 7-10 | no |
| 17 | **Software deployment and uninstall** **(done, phase 8s; needs real-machine tests)** | A software catalog (admins keep it; exact package name per package manager: apt, dnf, winget) is the only allow-list: new job kinds `install_software` and `remove_software` take their name from it, never from typed text. Deploy to chosen machines or a whole group (one signed job per machine; skipped machines are listed with the reason; group batches are approved together, the two-admin rule still applies per job). Install leaves an installed copy alone, refuses plans that remove or downgrade anything or exceed 60 packages; uninstall takes only the named package and stops if anything else would go (no purge, no autoremove). Windows through winget (`--exact --silent`), judged by what is installed afterwards. Needs agent 0.9.0 (job level 3). Homebrew waits for the macOS agent (item 19). Migration 027 | 5 | yes |
| 18 | **Remote script run** (Bash, PowerShell) **(done, phase 8t; needs real-machine tests)** | Saved scripts only (the Scripts page; nothing typed on the spot), admins only (even to read). A script is approved when saved or changed, by another admin when the organization has two or more (a single admin approves their own); any change to the text or shell is a new version that needs approving again. Each run is then a normal signed job, approved again on the Jobs page (second-admin rule). The signed text carries the whole script and its SHA-256; the agent checks both. A separate opt-in per machine (`allow-jobs --allow-scripts`, Windows `-AllowJobs -AllowScripts`). No arguments, no input, short environment, 10 s to 15 min limit (stops the whole process group), never retried, never restarts. Output: last 4,000 characters, secret-looking lines hidden by the agent and again by the server. Preview = syntax check only (`bash -n`, the PowerShell parser), allowed before approval. Up to 50 scripts of 8,000 characters per organization. Needs agent 0.10.0 (job level 4, migration 028) | 5 | yes |
| 19 | **macOS agent** **(8u read-only part done; needs real-Mac tests; 8v "update now" still to build)** | Decided with Nadia: both read-only and update-now, in two pushes. **8u (agent 0.11.0, migration 029, no jobs yet):** inventory of Homebrew formulae and casks (`install_source` `brew`, matched by name like pip; `_N` revision stripped), apps in /Applications (`app`, read from each bundle's Info.plist, matched like Windows programs; Apple's own apps and cask-installed apps skipped), Python packages (only from a real Python, never Apple's stub without the Command Line Tools). macOS itself is **not** matched against CVEs (Apple publishes no machine-readable fix list); only its version is used for an estimated end-of-support label (Apple's habit of patching the latest three releases). Hardware from `system_profiler`, `sysctl`, `networksetup`, `statvfs` of the Data volume. Waiting updates: `softwareupdate -l` plus `brew outdated` (manager `softwareupdate`, no security flag, every 6 hours). Homebrew refuses to run as root, so the LaunchDaemon agent runs it as the owner of the Homebrew folder through `sudo -n -u`. Builds for Apple silicon and Intel (GitHub runners `macos-15` and `macos-15-intel`), ad-hoc signed only, installed by `install-macos.sh` (picks the build, checks SHA-256, launchd daemon every hour). **8v:** Mac jobs (`brew upgrade`, `softwareupdate -i`), agent 0.12.0, job level 5 | 10 | yes |

Notes:
- Items 1-12 only read. From item 13 VRAS can change machines, which is a bigger trust and security step. It stays off unless the person who controls the machine opts in on that machine (`sudo vras-agent allow-jobs`). Item 13 can only upgrade named packages on Linux; it never reboots, installs new packages (so no new kernels) or removes anything.
- How item 13 is protected: the VRAS server signs each approved job with an Ed25519 key (`JOB_SIGNING_KEY`, held only in Render); the agent pins the matching public key when its owner opts in and checks signature, machine id, expiry and replay before acting. A second admin must approve when the organization has two or more admins. Later items (14, 15, 17, 18) reuse this channel and these rules.
- Each item ends with: tests, live check, docs (`RUNBOOK`, `USER_GUIDE`, `LAUNCH`), a zip.

### Not building in Phase 1 (and why)
- **Browser remote desktop:** needs relay servers and bandwidth, which cost money at any scale.
- **Peer-to-peer patch distribution:** a bandwidth feature for large fleets; machines download straight from their vendor instead.
- **Action1's curated third-party app repository:** a full-time packaging effort. We use vendor catalogs (winget, apt, dnf, brew).
- **SAML, Entra ID, Okta, Active Directory sign-in:** need a paid Supabase plan or paid identity services.
- **SOC 2 and ISO 27001 certification:** audits cost money; revisit at launch.

## Phase 2: market differentiators (after Phase 1)

1. **Guided remediation:** plain-language "what to do and what could break" per action, built from our own data and rules (no paid AI service). A bring-your-own-key option for any language model can come later, paid by the customer.
2. **Compliance audit packs:** evidence bundles (Cyber Essentials, ISO 27001, HIPAA, PCI) built from history, SLAs, coverage and the audit log; PDF and CSV.
3. **MSP all-clients page, pooled billing and white-label reports.**
4. **Language-package scanning with OSV.dev** (pip, npm, and more) and **SBOM export** (CycloneDX).
5. **Exploit watch:** alert when EPSS jumps or a CVE we track newly enters CISA KEV.
6. **Ticket hand-off:** one-click GitHub, Jira or e-mail ticket per action (webhooks).
7. **Configuration checks:** read-only CIS-style checks from the agent (SSH settings, firewall, disk encryption).
8. **Insurer evidence pack:** a one-page, dated, signed-by-VRAS summary a cyber-insurance questionnaire accepts.
