# VRAS user guide

VRAS tells you which of your machines have software with known vulnerabilities, and which ones to fix first.

## 1. Sign in
Open the dashboard, choose **Sign up**, confirm your email, then sign in. The first person to create an organisation becomes its admin.

If **Continue with Google** or **Continue with GitHub** is shown on the sign-in page, you can use it instead of a password. Use the same email address your invitation was sent to; an invitation can only be accepted from an address the provider has verified. Two-factor sign-in (section 9), if enabled on your account, is still asked for.

## 2. Add a machine
1. Go to **Machines**, click **Add machine**, choose Linux, Windows or Mac.
2. Copy the install command (the **Copy** button) and run it on the machine as administrator (`sudo` on Linux; an elevated PowerShell on Windows). The command contains a single-use token that expires after 24 hours. On Windows it downloads the agent from the VRAS releases page and checks its checksum before installing. Later: `install.ps1 -UpdateOnly` updates the agent, `install.ps1 -Uninstall` removes it (then delete the machine in the dashboard too).
3. The machine appears in the list within a minute and its first scan starts. Several machines may share a hostname; they are told apart by IP address.

## 3. Read the Risks page
- Each row is one vulnerability (CVE) on one machine; `#` is just a row number.
- **Score 0-100** combines severity (CVSS), how likely it is to be exploited soon (EPSS) and whether a public exploit exists. 80+ is Critical, 60+ High, 30+ Medium.
- Filter by severity, status, machine, or **OS family** (Windows, Linux, Debian-based, Ubuntu, Kali, Red Hat, macOS). Export the filtered list as CSV.
- Software from the same source package (for example the several `libssl` packages from OpenSSL) is shown once.
- Fixes your Linux vendor already backported are not reported as vulnerable. This covers Debian, Ubuntu and Kali, and the Red Hat family (RHEL, AlmaLinux, Rocky Linux and CentOS Stream, version 8 and newer, from the free AlmaLinux and Rocky security errata). Older systems (for example CentOS 7), Oracle Linux, Amazon Linux, Fedora and SUSE are not covered yet: for those, VRAS compares the upstream version number only, so a patched machine can still be listed. On a Red Hat family machine the **How to fix** version is the build your vendor shipped the fix in (for example `1:3.0.7-28.el9_4`; the leading `1:` is the package epoch and can be ignored).
- Click a row to see **How to fix**: the version to update to (when known), a command you can copy for that package type (apt, dnf, pip, npm or winget) and a link to the advisory. Read a command before you run it. A version marked as the project's own release may be numbered differently by your vendor; if no version is shown, install the newest update your vendor offers.

## 3b. Use the Actions page
The **Actions** page turns the long list into a short one: each card is one update (for example "Update curl 7.81.0 → 7.81.0-1ubuntu1.99+") with the machines it applies to, how many findings it clears and what share of your open risk that is. Do them from the top.
- Updates for vulnerabilities that attackers are already using (CISA's *Known Exploited* list) come first, earliest CISA deadline first. The deadline is CISA's date for US government agencies; treat it as a good "fix by" date for yourself too.
- The green banner says how much risk the first few actions remove together.
- **No fix released yet** lists packages where your vendor has not published an update. Nothing to install today; check again later or reduce exposure.
- The same top three appear on the Overview page under **Fix this first**.
- **How to do this safely** (under each card) opens guidance written for that update: what to do before you start, the steps (with commands you can copy), what could break, how to check it worked, and how to go back. VRAS writes it from its own rules about the kind of package (a kernel, an encryption library, a web server, a database, a browser and so on), so it can tell you when a service or the machine needs a restart. It does not know your setup: for anything important read the vendor's notes and try one machine first.
- **Create ticket** (under each card) turns the update into a ticket: title, severity, CISA deadline, machines, CVEs and the command to run. **Copy as text** and **E-mail** work for everyone. Analysts and admins also see **Send to ...** buttons for the destinations an admin set up under Alerts (see *Ticket destinations*). VRAS does not check whether a ticket for the same update already exists.

## 3c. Find software (Software page)
The **Software** page lists everything installed on your machines, one row per program and version, with how many machines have it and how many open findings it has.
- Type what you are looking for in **Search**: a program, a version, or both ("openssl 3.0.2"). Every word must match.
- Filter by operating system, kind (Linux packages, Python, Windows programs...) or one machine.
- Click a row to see which machines have exactly that version.
- **Export CSV** gives one line per machine and program, using the same filters.

## 3d. Groups
Groups let you look at part of your fleet at a time: Production, one customer, the laptops, a test lab.
- Admins open **Groups**, type a name and press **Create group**, then **Choose machines** to tick the machines that belong to it. A machine can be in several groups. Groups can be renamed or deleted; deleting a group never deletes machines.
- Everyone can use the **Group** drop-down on Overview, Risks, Actions, Machines, Software and Report. The page then shows only the machines in that group (the Report says which group it covers). The choice is kept in the address, so you can bookmark it or send the link to a colleague.
- The 30-day trend on Overview is kept for all machines together, so it is hidden while a group is chosen.
- The drop-down only appears once at least one group exists.

## 3e. Packages and the software bill of materials (Packages page)
**Packages** lists the libraries (Python and npm packages, and optionally your projects' own dependencies) on your machines and, for the exact version, the advisories published for it on OSV.dev (a free public database that also carries the GitHub advisories). It is a separate page on purpose: library advisories are many, and keeping them out of Risks, Overview, alerts and Actions means they never push an operating-system update off your list.
- **What you see**: a row per package version, with its worst advisory (CRITICAL to LOW, or UNRATED when the advisory does not say), a red **Exploited** tag when one of its CVEs is on CISA's list of vulnerabilities attackers are using now, how many advisories and machines, and **Upgrade to** (the smallest version that clears all of them, or "no single fix" when one advisory has no fixed version). Click a package to read each advisory, its CVE numbers (a link opens the advisory on osv.dev) and the machines that have it.
- **Show**: *With advisories* (the default), *Checked, no advisories*, *Not checked yet*, or *All packages*. Search by package, version or advisory number; narrow by group or machine.
- **Not checked yet** means VRAS has not asked OSV.dev about that version. It is never shown as safe. The check runs every day; an admin can press **Check now** to do it immediately. If OSV.dev could not be reached, the versions stay "not checked yet" and are tried again.
- **Which libraries.** Python and npm packages installed on the machine (agent 0.13.0 or newer also lists npm packages installed globally), and, only if you choose, the libraries named in the dependency files of your own projects (Python, npm, Go, Java and Rust). Rows from project files carry a small **project** tag, and clicking one shows the folders they were found in. Use **Found** and **Language** to narrow the list.
- **Choosing project folders (optional, per machine).** Nothing in your folders is read unless the machine's owner asks for it: run `sudo vras-agent scan-paths add /srv/myapp` (on Windows, from an elevated prompt, `vras-agent scan-paths add D:\Projects\myapp`), or add `--scan-path /srv/myapp` to the install command. `scan-paths list` shows the chosen folders, `scan-paths remove FOLDER` or `scan-paths clear` stops it. The agent reads only files named `requirements.txt`, `Pipfile.lock`, `poetry.lock`, `package-lock.json`, `go.sum`, `Cargo.lock` and `pom.xml`, and sends only library names, versions and the folder; never the file contents. Libraries pinned with `>=` or a range cannot be checked because the exact version is not known. If a machine has more libraries than the agent sends, the page tells you; choose narrower folders.
- **Download SBOM** (analysts and admins) saves a CycloneDX 1.5 file (JSON), the format customers, auditors and tools such as Dependency-Track expect. It covers the machine, group or whole organization you have chosen on the page, lists every installed program and package, and the libraries from project folders, with their package URL, and includes the known vulnerabilities (the advisories shown here for libraries and VRAS's open findings for everything else). Hostnames are not written into the file; it shows how many machines have each item.
- VRAS sends only public package names and versions to OSV.dev, never machine names or anything else about you.

## 3f. Compliance packs (Compliance page)
**Compliance** (analysts and admins) builds an evidence pack for an audit or a customer questionnaire. Choose a framework (**Cyber Essentials**, **ISO 27001** Annex A, **PCI DSS** or the **HIPAA Security Rule**), a period (30 to 365 days) and, if you like, one group.
- Every control is listed with what it asks and one of three labels: **Evidenced by VRAS**, **Partly evidenced**, or **Not evidenced by VRAS**. The last one is deliberate: VRAS does not see whether people use multi-factor sign-in or whether backups work, so those controls tell you to gather other evidence rather than showing a false tick. Controls about firewalls, malware protection and settings are **partly** evidenced: VRAS reads those settings on each machine (see the Configuration page) but not your network firewall or other antivirus products.
- Where VRAS can see something it adds checks, for example how many critical findings are past their deadline, which machines stopped reporting, which operating systems the vendor no longer supports, and how many admins you have. **Needs attention** means a check found something to fix first.
- **Print** saves the page as a PDF from your browser. **Download PDF** makes a formatted file on the server. **Download CSV** gives one row per check for a spreadsheet.
- The pack ends with a **fingerprint**. If anyone changes the numbers later, the fingerprint no longer matches.
- A pack supports an assessment; it is **not a certification**. Control numbers were written from general knowledge, so check them against the current standard. Every download is recorded in the audit log.

## 3g. Insurer evidence pack (Insurer pack page, admins)
**Insurer pack** makes one dated page of plain answers to what cyber-insurance questionnaires usually ask, so a broker or insurer can see evidence instead of a form filled in from memory.
- Each answer is **Yes**, **Partly**, **No** or **Not evidenced by VRAS**, with the numbers behind it: whether you keep an inventory, whether every system runs a supported version, whether critical and high patches are installed within 30 days, whether vulnerabilities attackers are using are fixed, how fast fixes are made, whether libraries are checked, whether admin access is limited, and whether changes are approved and logged. Two more come from the Configuration page: whether a firewall is switched on on every computer, and whether disk encryption is. They say **Not evidenced** until machines report, and **Partly** when some machines fail or have not reported.
- A second list shows what VRAS **cannot** see (multi-factor sign-in, anti-malware, backups, network firewalls, e-mail filtering, encryption of data in databases and backups, training, an incident plan). Answer those from your own records; they are listed so a blank is never read as a yes.
- **Download PDF** makes the one-page summary. **Download signed file** makes a `.json` copy. **Send both to your broker.** The pack is signed by VRAS: the insurer opens the **Check a VRAS evidence pack** page (no account needed; its address is printed on the PDF), uploads the `.json` file and sees whether it is genuine and unchanged.
- The pack is dated and valid for 30 days; make a new one for each questionnaire. You can choose the period used for the time-to-fix figures and limit it to one group (the scope is printed on it).
- If the page says signing is not switched on, the owner of the VRAS server has not set the signing key yet: you can read the pack but not download it.
- A pack reports what VRAS sees. It is not an audit or a guarantee of security, and you are responsible for the answers you give your insurer.

## 3h. Configuration checks (Configuration page)
**Configuration** shows how each machine is set up, from settings the agent reads: whether the firewall is on, whether the disk is encrypted, whether SSH allows direct root login, whether automatic updates are on, whether Defender is protecting a Windows PC, whether FileVault is on for a Mac, and about 20 more (12 on Linux, 11 on Windows, 7 on Macs). The agent only **reads** these settings; it never changes anything. It is a separate page on purpose: a setting is not a vulnerability, so it never appears in Risks, never raises an alert and never lands on the Actions list.
- **Machines reporting** counts the machines that sent results. Machines need agent 0.14.0 or newer; the rest show *Not reporting yet*. A missing result is never shown as a pass.
- **By check** lists each check with how many machines fail, pass or could not be read, worst first. Click a check for **why it matters**, **how to fix it** and which machines fail, with a line of evidence from each machine. **By machine** lists the machines; click one for all its results and for what changed in the last 90 days (for example "A host firewall is active went from fail to pass").
- **Could not tell** means the agent was not able to read that setting (often because it was not allowed to). It is not a pass; run the agent as the installed service rather than by hand, or ask me what the evidence line says.
- **Impact** (high, medium, low) is our own rating of how much a failure matters. Start with the high ones.
- **Some failures are fine by design.** A cloud server whose provider's firewall protects it may show *no host firewall*; a jump host may need SSH passwords. Leave such a check as it is and note the reason for your auditor. Filters narrow the page to one system (Linux, Windows or macOS) or one group.
- **Download CSV** (analysts and admins) gives one row per machine and check, with the fix for every failure.
- The checks also feed the **Compliance** packs (the firewall, malware, hardening, account and encryption lines) and two answers in the **Insurer pack**.
- **Not the CIS Benchmarks.** These are VRAS's own plain-language checks. Each shows the nearest *CIS Controls v8* safeguard as a pointer, but those numbers were written from general knowledge and have not been checked, and a clean page does not mean you comply with CIS. Your own written security standard still decides what is required.

## 4. Work through findings
Each finding has a status: **open**, **acknowledged**, **resolved** or **false positive**. Change it from the Risks page once you have updated the software or decided it does not apply. By default only open findings are shown; use the Status filter to see the rest. Findings that disappear because the software was updated are closed automatically; resolved and false-positive ones are kept as history.

## 2b. Macs
- Choose **Mac (Terminal)** in Add machine, copy the command and paste it into Terminal. It asks for your password (`sudo`). The installer works out whether this is an Apple silicon or an Intel Mac, downloads the right program, checks its SHA-256 against the release, registers the Mac and schedules an hourly report (a launchd daemon). Later: `sudo bash ./install-macos.sh --update-only` updates the agent, `--uninstall` removes it (then delete the machine in the dashboard too).
- The agent is **not signed with an Apple certificate** (that costs money), so install it with the script, not by opening a browser download, or macOS may refuse to open it.
- VRAS lists **Homebrew** formulae and casks, **applications** in /Applications (Apple's own apps, and apps a Homebrew cask installed, are not listed twice) and Python packages, and matches them against known vulnerabilities. **macOS itself is not matched** against vulnerabilities, because Apple publishes no machine-readable list of what each update fixes; the machine list instead shows when your macOS release stops getting security updates. Apple publishes no dates, so those dates are estimates based on its habit of patching the latest three releases.
- **Waiting updates** come from Apple's Software Update and from Homebrew, about every 6 hours. Apple does not say which updates are security fixes, so none are marked as security, and the list says so. Homebrew's list is only as fresh as its last `brew update`.
- Agent 0.11.0 **only reads**. From **0.12.0** a Mac can also take **Update now** (section 4d), but only if its owner opts in: add `--allow-jobs` when installing (and `--allow-reboot` if it may be restarted), or run `sudo /usr/local/bin/vras-agent allow-jobs` later. Installing and removing software, saved scripts and policies do not work on Macs yet.

## 4b. Hardware and end of support (Machines page)
- Press **Details** on a machine to see its manufacturer, model, serial number, processor, memory, disks (free space), network card addresses, how long it has been running and whether it is waiting for a restart. Everyone in the organization can open it.
- These details arrive with the agent's normal hourly report from **agent version 0.3.0**. Until a machine's agent is updated, Details shows only the operating system and says so. VRAS only reads these values; it changes nothing on the machine.
- A **red "Support ended"** or **amber "Support ends …"** label next to a machine's operating system means the vendor has stopped, or will soon stop, giving it security updates. Such a machine keeps collecting vulnerabilities that can never be patched, so plan its upgrade or replacement. Systems VRAS does not know show no label. On Windows, Home and Pro editions reach end of support earlier than Enterprise and Education; if the edition is not reported yet, the earlier (Home/Pro) date is used.
- "Restart needed: Yes" means updates are installed but not active until the machine is restarted. On Red Hat family Linux systems this cannot be told and shows "cannot tell".

## 3i. Managing several clients (MSP partners: Clients and Partner settings)
This is for IT service providers who look after other companies. The VRAS owner sets up a **partner account** for you; you then add each client company as its own organization, and your staff reach all of them with one login.
- **Clients** (sidebar, partner staff only; you land here after signing in) lists every client with its machines, open critical and high findings and when it last reported, worst first. **Open** switches into that client: from there every page works as usual. **Download CSV** gives the same list. Admins add a client with the **New client** box; invite the client's own people from that client's **Settings, Team** if they should see it themselves.
- **One shared machine pool.** All your clients share a single machine limit, set by the VRAS owner (shown at the top of Clients, for example "4 of 10 machines used"). When it is full no client can enrol a new machine until the pool is raised. Each client's Subscription page says it is managed by you; you are billed by the VRAS owner outside the app.
- **Your role applies everywhere.** An admin on the partner account is an admin in every client; an analyst or viewer has that role in every client. Whatever you do inside a client shows in its audit log under your e-mail.
- **Partner settings** has three parts. **Branding**: your display name, accent colour, a small logo (PNG or JPEG under 300 KB) and a tick to remove the "Powered by VRAS" line. It is used on your clients' **Report page** (the printable security report), on the **compliance and insurer PDFs** and in **scheduled report e-mails** (name and colour, no logo). The wording about findings is never changed; the insurer pack is still signed by VRAS. **Staff**: add a person by e-mail and choose a role; the person must already have a VRAS account (ask them to sign up first), and can work for only one partner. **Activity** lists recent changes.
- If you have no client yet, only Clients, Partner settings and Help show.

## 4c. Missing updates (Machines page)
- The **Updates** column shows how many updates the machine's package manager says are waiting, and how many are security updates. A dash means the machine does not report updates yet (it needs **agent version 0.4.0**, on Debian, Ubuntu or Red Hat family Linux).
- Press **Details** for the list. Security updates come first. For each update VRAS shows the open findings it is **known to fix** (your vendor's fixed version is reached) and, separately, how many other open findings on the same package it **may also fix**. Install the updates that clear the most serious findings first; the Actions page gives the commands.
- VRAS only reads the list the machine already has. It does not refresh the package lists, so the answer is as fresh as the machine's own refresh (most systems do this daily). It installs nothing unless you switch on **Update now** for a machine (see 4d).
- On some Red Hat family systems the vendor publishes no security labels. The page then says it cannot tell which updates are security updates instead of showing zero.
- **Windows machines** (needs **agent version 0.5.0**): the agent asks Windows Update what is waiting, about every 6 hours (the check contacts Microsoft or your WSUS server, like pressing "Check for updates"). Each update shows its title and KB number, Microsoft's severity label (Critical, Important, Moderate, Low), whether it needs a **restart**, and the **CVEs Microsoft says it fixes**. VRAS says an update **clears** a finding only when Microsoft lists that CVE and the machine has that finding open; updates that list no CVEs clear nothing in VRAS's view even though they may matter. Drivers and Defender definition updates are left out. VRAS never installs, downloads or hides anything.
- The **Missing updates** saved report lists every waiting update on every machine (one row each, with title, Microsoft severity and restart needed for Windows), for a patch meeting or an auditor.

## 4d. Update now (Linux, Windows and Mac, admins)
Off by default: a machine only accepts requests from VRAS after someone on that machine opts in: on Linux `sudo vras-agent allow-jobs` (or install with `--allow-jobs`); on Windows `install.ps1 -AllowJobs` in an administrator PowerShell. It needs **agent version 0.6.0 on Linux, 0.7.0 on Windows** and the VRAS owner must have switched it on for the server. `sudo vras-agent allow-jobs --revoke` turns it off again.
- Open **Machines**, **Details**, find **Waiting updates**, tick the packages you want and press **Update selected now** (up to 20 at a time). **Preview only** asks the machine to work out what it would do and change nothing.
- The request is only saved. On the **Jobs** page (admins) someone approves it. If your organization has two or more admins, a different admin than the one who asked has to approve it; with one admin you approve your own request.
- Within about 5 to 10 minutes the machine picks it up, upgrades **only the packages you ticked** (plus anything those packages cannot work without, which is listed), and reports the version before and after and the package manager's output. It **restarts** the machine only if you asked for that and the machine's owner allowed it (see *Maintenance windows, restarts and retries* below; otherwise the result tells you if a restart is now needed) and it **stops without changing anything** if the update would install a new package (such as a new kernel), remove something, or touch more than 50 packages. Use your normal update process for those.
- A machine only runs requests that were approved in VRAS, are meant for it and have not expired (requests nobody approves expire after 24 hours; approved ones expire after 2 hours if the machine is off). You can **Cancel** a request that has not started. Everything is in the audit log (Settings).

**Windows machines.** Details lists Windows updates (by KB number) and, if winget is installed, apps winget can upgrade (marked "app upgrade (winget)", with installed and new version). Tick one kind per request: Windows updates are installed through Windows Update, apps through `winget upgrade`. The machine installs **only what you ticked**, restarts only if asked and allowed (otherwise the result says if a restart is needed), skips an update that needs someone to answer a question or accept a licence (accept it in Windows Update yourself first), and only upgrades apps already installed (never installs or removes one). By opting a PC in you accept winget's package and source agreements for these upgrades. winget running as the system sees apps installed for all users, not per-user apps. Approval, the two-admin rule, expiry and the audit log work exactly as above. `install.ps1 -RevokeJobs` turns it off again.

**Maintenance windows, restarts and retries (agent 0.8.0).**
- **Maintenance windows** (Maintenance page; admins change them, everyone in the organization can read them). A window is a name, the days of the week, a start time, how long it stays open, a time zone and what it covers (every machine, or one group). The start time is the clock time in that time zone, so it follows daylight saving. Up to 20 windows; a machine under several windows can run in any of them; an unticked "In use" window is ignored.
- A machine that falls under a window only runs **real** requests while a window is open. Approve a request when the window is closed and it waits (the Jobs page says "waiting for the maintenance window" and when it opens). The approval is valid until the end of the next window (at most about 9 days). **Preview only** is never held back. Machines with no window behave as before (within about 5 to 10 minutes).
- **Run now even outside the window**: when you save a request for a machine whose window is closed, tick this to skip the wait. It is recorded in the audit log. Machines need **agent 0.8.0**; with an older agent the request is refused until the agent is updated or you choose run now.
- **Restart afterwards if the update needs it**: off unless the machine's owner switched it on (`sudo vras-agent allow-jobs --allow-reboot` on Linux, `install.ps1 -AllowJobs -AllowReboot` on Windows; running `allow-jobs` / `-AllowJobs` again without the flag turns it off). Then the option appears when you save a request. The machine restarts only if the update says a restart is needed, after a 10 minute warning on screen. Cancel it on the machine with `sudo shutdown -c` (Linux) or `shutdown /a` (Windows). The result says whether a restart was scheduled.
- **Try again automatically**: choose "up to 2 times" or "up to 3 times" when you save a request. Only failures the agent recognises as temporary are retried (the package manager is busy, no network, an update failed to download), 30 minutes apart, and nothing had changed on the machine. A refusal, or a real install error, is never retried. A retry reuses the original approval (it is in the audit log as `job.retry`). **Try again** on a failed or expired request on the Jobs page saves a fresh request that needs a new approval.

**Update policies and rings (Policies page).** A policy lets VRAS ask for updates by itself, one ring of machines at a time, instead of an admin ticking updates by hand. Everyone in the organization can read policies; admins change them.
- **Rings** are groups of machines (create them on the Groups page first), up to five per policy, in order. For example ring 1 = *Canary* (a few machines), ring 2 = *Everyone else*. Ring 1 is asked first. A machine in a later ring is only asked for an update version after the previous ring has **installed that exact version** on at least the percentage you set (50% to 100%) of its machines, and after the **wait** you set (0 to 30 days, counted from the last success). If too many fail, that update is **paused** for the later rings; the policy's **Status** lists what is held and why. If nobody in the previous ring has the update, it is not held.
- **Which updates**: security updates only, or all waiting updates. **Never touch these packages**: names, or a prefix ending in `*` (for example `linux-image*`). Linux machines get package upgrades; Windows machines get Windows updates by KB number (not winget apps).
- Requests are ordinary update-now requests: the machine must have opted in, they follow **maintenance windows**, restart permission and retries, and they show on the **Jobs** page as "policy: name". A policy asks for each update version at most **once per machine**, so a failed update is never retried in a loop (ask again by hand if you want to). One request at a time per machine, at most 20 updates each. A machine is checked when it asks for work, at most every 15 minutes.
- **Approval**: by default each request waits on the Jobs page and **any admin** may approve it (nobody asked as a person, so the two-admin rule does not block it). A policy for **security updates only** may instead **approve requests automatically**. That skips the click, so it is guarded: with two or more admins, a **second admin must press Confirm** on the Policies page before it starts, and again after any change to the policy. Turn it off at any time by changing the policy. Everything, including "approved automatically by policy X", is in the audit log.
- Restarting after an update: tick it on the policy; it only happens on machines whose owner allowed restarts and when the update says one is needed.

**Installing and removing software (Software catalog page).** Everyone can read the catalog; admins keep it and use it. The catalog is the list of programs you have approved, each with the exact package name for each kind of machine: apt (Debian, Ubuntu), dnf (Red Hat, Rocky, Alma) and winget id (Windows). Only programs on it can ever be sent to a machine.
- **Install** or **Remove** on a program, then choose machines (only those set up for update-now are listed) or a whole group. VRAS makes one request per machine with the right name for it and lists the machines it left out and why: not set up, not reported for two days, a request already in progress, an agent older than 0.9.0, or no package name for that system.
- **Approval** is the same as for updates: real requests wait on the Jobs page, and with two or more admins someone other than the person who asked approves. For a group, **Approve all** approves the whole batch at once (machines you may not approve are left for another admin). **Preview only** works out what would happen and changes nothing.
- **Install** leaves a program that is already installed alone (it never upgrades it). It may bring along the libraries the program needs, and it stops if the plan would remove or downgrade anything or touch more than 60 packages. **Remove** takes only the named program: if removing it would also remove any other package, that machine stops and changes nothing; settings and personal files stay. On Windows both go through winget, and the result is judged by what is installed afterwards. Apps installed for one user only may not be seen, because the agent runs as the system.
- Maintenance windows, restarts, retries and the audit log work as for updates. A failed install or removal is requested again from the catalog (there is no Try again button).

**Running scripts on machines (Scripts page, admins only).** The Scripts page is a library of saved scripts: **bash** for Linux machines, **PowerShell** for Windows machines. Only a saved script can be run; nobody can type one on the spot, and non-admins cannot even read the library.
- **Never put passwords, keys or tokens in a script.** The text is stored in VRAS and sent to each machine. Scripts take no arguments and cannot ask a question.
- **Approval, twice.** A new script, and every change to its text or shell, is a new version that has to be approved on the Scripts page before it can run for real: by someone other than the person who last changed it when you have two or more admins, by yourself when you are the only admin. Changing only the name or description needs no new approval. A **Preview** is always allowed: the machine checks the script for typing mistakes and runs nothing. Each run is then approved again on the Jobs page, like any other request.
- **Run** on chosen machines or a whole group, with a time limit of 30 seconds to 15 minutes. Machines of the wrong kind (a bash script on Windows) and machines whose owner has not switched scripts on are skipped, and you are told why.
- **Switch it on per machine, separately from updates.** `sudo vras-agent allow-jobs --allow-scripts` on Linux, `.\install.ps1 -AllowJobs -AllowScripts` on Windows (agent 0.10.0 or newer). Running allow-jobs again without the flag turns it off. A script can do anything the system account can, so this is its own decision.
- **What happens on the machine:** the signed request carries the script and its fingerprint (SHA-256); the machine checks both, runs the script once in a private folder with no input and a short list of environment variables, stops it (and anything it started) at the time limit, and deletes the file. It never restarts the machine and is never repeated automatically; there is no Try again button.
- **Output:** the Jobs page shows the exit code and the last 4,000 characters the script printed. Lines that look like passwords or tokens are hidden first (on the machine, and again by the server). That is a safety net, not a guarantee: do not make a script print secrets.
- The audit log records who saved, changed, approved, deleted and asked to run a script, with its name and fingerprint but never its text. Up to 50 scripts of 8,000 characters each.
- **On a Mac** (agent 0.12.0 or newer, switched on with `sudo /usr/local/bin/vras-agent allow-jobs`) you tick either **Homebrew packages** (formulae and casks) or **Apple updates**, one kind per request. Use **Preview only** first. Homebrew runs as the account that owns Homebrew, plans before it acts, upgrades only what you ticked and leaves old versions in place; a cask that needs an administrator password, or whose app is open, fails with a clear message and changes nothing. Apple updates that need no restart (Safari, Command Line Tools) install reliably. **macOS system updates are best effort**: on Apple silicon they usually need an administrator's password that a background job does not have, so the result says so and you install them from System Settings. A restart happens only if you ask and the owner allowed it (`--allow-reboot`).

## 5. Manage machines (admins)
- **Rename** gives a machine a friendly name shown everywhere.
- **Delete** removes the machine and its findings; its agent stops working.
- Roles: *viewer* reads, *analyst* resolves findings, *admin* manages machines, install tokens, people and settings.

## 6. Alerts
On the **Alerts** page create a rule such as "email me when a CRITICAL appears". Emails are sent only if the operator has configured the email key; otherwise alerts are still recorded in the log on that page.

### Chat and webhook alerts
Under the rules on the **Alerts** page, admins can add a **webhook**: VRAS posts a message to Slack, Microsoft Teams, Discord, or any address that accepts JSON (Zapier, n8n, your own server). This needs no e-mail setup.
1. Create the webhook in your chat tool and copy its address (Slack: Incoming Webhooks; Teams: the "Post to a channel when a webhook request is received" workflow; Discord: channel settings, Integrations, Webhooks).
2. On the Alerts page choose *Send to*, paste the address, pick what to be told about, and press **Add webhook**.
3. Press **Send test**: a message should appear in the channel within seconds. If not, the reason is shown (for example "the receiver answered HTTP 404").
- You can be told about: a new finding at or above a severity you choose; a new finding that CISA says is being exploited in the wild (any severity); a machine that has not reported for 2 days (checked once a day); and **exploit watch**: a vulnerability you already have open that newly appears on CISA's exploited list, or whose chance of being exploited (EPSS) jumps by at least 10 points to at least 20% (checked once a day, using a reference value about a week old). The same events appear on Overview under **Exploit watch, last 30 days**, whether or not you set up a webhook.
- One message is sent per machine report, listing the worst findings first (up to 10, with a count of the rest).
- The address is a secret. After you save it VRAS shows only its last few characters. To change it, delete the webhook and add it again. **Pause** stops messages without deleting.
- Only `https` addresses on public servers are accepted; addresses that point inside a private network are refused.

### Ticket destinations
Under the webhooks on the **Alerts** page, admins choose where **Create ticket** on the Actions page sends an update. Up to 10 destinations:
- **GitHub issue link**: give a repository as `owner/name`. A click opens GitHub's *New issue* page with the title and text filled in; you review it and press **Submit** in your own GitHub session. Nothing but the repository name is stored.
- **Ticket webhook**: VRAS sends the ticket as JSON to an address you paste (Jira: Automation rule with the *Incoming webhook* trigger and a *Create issue* action; Zapier and n8n work too). Treat the address like a password; VRAS hides it after you save.
- **GitHub: create the issue for me**: a fine-grained personal access token limited to one repository with *Issues: Read and write*. VRAS checks it when you add it, keeps it encrypted, and never shows it again.
- **Jira Cloud: create the issue for me**: your Jira address (for example `your-team.atlassian.net`), the project key, an issue type (default *Task*), the e-mail of the account that owns the API token, and the token from id.atlassian.com. Tickets appear to come from that account.
The last two need the owner of VRAS to have switched on token storage; the form says so if not. The destinations list shows when each last worked or why it failed. Deleting a destination also deletes its saved token.

## 7. Team (Settings, Team)
Admins invite colleagues by e-mail and choose a role. The invited person signs up or signs in with that same address and presses **Accept**. Admins can change roles or remove people; anyone can leave. An organization always keeps at least one admin, so the last admin cannot be removed or demoted.

## 7b. Plans and billing (Subscription page)
- **Free** covers a small number of machines; **Pro** raises the limit. Everyone can see the plan and usage; admins can change it.
- **Upgrade to Pro** opens a secure payment window run by Paddle, our payment provider (merchant of record): it takes the card, handles tax and sends invoices. VRAS never sees card details. Choose monthly or yearly.
- **Manage billing** opens Paddle's portal: update the card, download invoices, cancel.
- After you cancel you keep Pro until the paid period ends, then return to Free. Data is kept. Machines above the Free limit keep reporting, but new ones cannot be added until you are under the limit.
- If a payment fails the plan stays active while the card is retried, and admins get an e-mail.
- Larger needs (more machines, invoicing, a custom agreement): contact the VRAS owner.
- If a service provider manages your organization, the page says "Managed by ..." and shows your machines against their shared pool; there is no Upgrade button, ask your provider.

## 8. Organization, report, audit log
- **Settings, Organization**: rename, plan and machine usage, weekly summary e-mail on/off, **Download my data**, **Delete this organization**.
- **Settings, Audit log** (admins): who did what and when.
- **Report**: one-page summary with a **Remediation speed** section; **Print / Save as PDF**. Choose a group to report on part of the fleet.

### Remediation deadlines and proof of progress
The Remediation speed section on the Report page shows how fast findings get fixed against deadlines you set. By default a critical finding should be fixed within 7 days, high 30, medium 90, low 180, and 14 days if CISA lists it as actively exploited. Admins press **Change deadlines** to use their own (a stricter or looser policy, for an auditor or a customer contract); **Back to defaults** undoes it.
- It lists how many open findings are past their deadline and the ones furthest past, how many were fixed in the chosen period (30, 90, 180 or 365 days), the middle time to fix, the time within which nine in ten were fixed, and the share fixed on time. A week-by-week list shows new against fixed findings.
- **Only fixes count as fixes**: software updated or removed, or a finding someone marked resolved. False positives and findings that disappeared because the vulnerability data changed are listed apart.
- **Early figures are small and partly estimated.** VRAS records history from phase 8c on. Findings that were already open then show "at least N days" and are left out of time-to-fix, because their true age is longer.
- **Export CSV** gives one row per finding (open now or closed in the period) with its deadline and whether it was fixed on time or late, for spreadsheets or auditors.

## 8b. Saved reports
The **Saved reports** page turns your data into spreadsheets, and can e-mail them to your team on a schedule.
- **Download a report now**: choose the report, optionally a group, and press **Download CSV**. The six reports are *Open vulnerabilities* (one row per finding, with the fixed version and whether CISA says it is being exploited), *Machines and their open findings*, *Installed software*, and *Remediation deadlines and time to fix* (one row per finding with its deadline and whether it was fixed on time), *Hardware and end-of-support* (one row per machine: model, serial number, processor, memory, disk space, uptime, restart needed and the vendor support date), and *Missing updates* (one row per waiting update per machine, security first, with the findings it clears). Files open in Excel or Google Sheets and hold up to 20,000 rows.
- **Save a report** (admins): press **New saved report**, name it, choose what goes in it, and choose to e-mail it every day, week or month. Pick the people to send it to from your team (invite others under Settings, Team first). The e-mail goes out in the morning UTC (09:30 in Pakistan) with the file attached. Choose *Never* to keep it saved just for one-click download.
- **Send now** e-mails a saved report immediately. **Edit** changes it; untick *Active* to pause the e-mails. If an e-mail could not be sent, the reason is shown on the report and VRAS tries again at the next daily run.
- Someone who is removed from your team stops receiving reports. Deleting a group also deletes the saved reports that were limited to it.
- For a one-page summary to print or save as PDF, use the Report page.

## 8c. API keys (Settings, API keys, admins)
An API key lets a script, a spreadsheet or another tool read your VRAS data without anyone's password, for example to pull the open findings into your own reporting every night.
1. Open **Settings, API keys**, type what the key is for (give each tool its own key), choose when it expires (90 days is a good default) and press **Create key**.
2. **Copy the key now.** It is shown once; VRAS keeps only a fingerprint. The window also shows a ready-to-run `curl` example. If you lose a key, revoke it and make a new one.
3. The tool sends the key with each request as `Authorization: Bearer <key>`. The list of calls is the API reference (`docs/api.yaml`).
- A key is **read-only**: it can read machines, findings, software, actions, groups, deadlines and reports. It cannot change anything and cannot see people, billing, settings or the audit log.
- The list shows each key's start (never the whole key), when it was last used and when it expires. **Revoke** stops a key at once. Revoke a key if it might have leaked or the person who set it up has left.
- Creating and revoking keys is recorded in the audit log. A key belongs to the organization, not to the admin who made it.
- Never put a key in a web page, a chat message or a public repository.

## 9. Password and two-factor
Signed in: **Change password** in the sidebar. Forgot it: **Forgot password?** on the sign-in page, then follow the emailed link (valid once, for one hour). Under **Settings, My security** you can turn on two-factor sign-in with an authenticator app.

## 10. Help inside the app
The **Help** page in the sidebar has this guide.

## Limits to know
Only CVEs from 2023 onward are matched. The agent reads installed software once an hour (a systemd timer on Linux, launchd on a Mac); it does not scan the network.
