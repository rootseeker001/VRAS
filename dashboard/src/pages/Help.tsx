import { PageHeader } from "../components/ui";

const SECTIONS: { title: string; body: string[] }[] = [
  {
    title: "Add a machine",
    body: [
      "Go to Machines, click Add machine and choose Linux, Windows or Mac. Copy the install command and run it on the machine as administrator (sudo on Linux and on a Mac, in Terminal).",
      "The command holds a single-use token that expires after 24 hours. The machine appears within a minute and its first scan starts. Several machines can share a hostname; they are told apart by IP address, and admins can give each one a friendly name with Rename.",
      "On Windows the command downloads the agent from the VRAS releases page and checks its checksum before installing. To update it later run install.ps1 -UpdateOnly; to remove it run install.ps1 -Uninstall (then delete the machine here too).",
    ],
  },
  {
    title: "Read the Risks page",
    body: [
      "Each row is one vulnerability (CVE) on one machine. The score runs 0 to 100 and combines severity (CVSS), the chance of exploitation soon (EPSS) and whether a public exploit exists. 80 and above is Critical, 60 High, 30 Medium.",
      "Filter by severity, status, machine or operating-system family, and export the filtered list as CSV. Software that comes from one source package (the several libssl packages from OpenSSL, for example) is shown once, and fixes your Linux vendor already backported are not reported (Debian, Ubuntu, Kali, and Red Hat family systems: RHEL, AlmaLinux, Rocky Linux and CentOS Stream 8 and newer).",
    ],
  },
  {
    title: "Use the Actions page",
    body: [
      "The Actions page turns the long list into a short one: each card is one update, with the machines it applies to, how many findings it clears and what share of your open risk that is. Start at the top.",
      "Updates for vulnerabilities that attackers are already using (CISA's Known Exploited list) come first, earliest CISA deadline first. Packages your vendor has not fixed yet are listed separately under No fix released yet.",
      "How to do this safely on a card opens plain-language guidance for that update: what to do in order (with the command to copy), what could break, what to do before you start, how to check that it worked, and how to go back. It is written from VRAS's own rules about the kind of package (a kernel, an encryption library, a web server, a database, a browser and so on), so it can say when a restart is needed, and it says plainly when a package is of no known kind. It does not know your setup, so read the vendor's notes for anything important and try one machine first.",
      "Create ticket on a card turns that update into a ticket with the severity, the CISA deadline, the machines, the CVEs and the command to run. Copy as text and E-mail work for everyone. Analysts and admins can also press Send to a destination an admin has set up under Alerts (GitHub, Jira or a ticket webhook). VRAS does not check whether a ticket for the same update already exists, so look before you press twice.",
    ],
  },
  {
    title: "Find software",
    body: [
      'The Software page lists everything installed on your machines, one row per program and version, with the number of machines and open findings. Search for a program, a version or both ("openssl 3.0.2"); click a row to see which machines have it; Export CSV saves the same list as one line per machine.',
    ],
  },
  {
    title: "Packages and the software bill of materials",
    body: [
      "The Packages page lists the libraries on your machines (Python and npm packages installed there and, if you choose, the libraries named in your own projects' dependency files) and the advisories OSV.dev (a free public database) has for the exact version. It is separate from Risks on purpose, so library advisories never push an operating-system update off your list. Each package shows its worst advisory, a red Exploited tag when a CVE is on CISA's list, and the version to upgrade to. Click a package to read each advisory.",
      "Not checked yet means VRAS has not asked OSV.dev about that version; it is never shown as safe. The check runs every day, and an admin can press Check now. Download SBOM (analysts and admins) saves a CycloneDX 1.5 file for the machine, group or organization you have chosen: every installed program and package with its package URL, plus the known vulnerabilities. Only public package names and versions are sent to OSV.dev. To include a project's own libraries (Python, npm, Go, Java, Rust), the machine's owner runs: sudo vras-agent scan-paths add FOLDER (agent 0.13.0 or newer); the agent then reads only the dependency files (requirements.txt, package-lock.json, go.sum, pom.xml and similar) in that folder and sends names and versions, never file contents. Use Found and Language to narrow the list.",
    ],
  },
  {
    title: "Managing several clients (service providers)",
    body: [
      "If you look after other companies, the VRAS owner can set up a partner account for you. Staff of a partner account see Clients and Partner settings in the sidebar and land on Clients after signing in. Clients lists every client with its machines, open critical and high findings and when it last reported; Open switches into one, and from there every page works as usual with your partner role (if you were also added to a client directly, you get the higher of the two roles). Admins add a client with New client and can download the list as CSV.",
      "All clients share one machine pool that the VRAS owner sets; the top of Clients shows how much is used, and when it is full no client can enrol a new machine until it is raised. A client's Subscription page says it is managed by you. In Partner settings, admins set a display name, accent colour and a small logo (PNG or JPEG under 300 KB), can remove the Powered by VRAS line, and add staff. Branding is used on the printable Report page, on the compliance and insurer PDFs and in scheduled report e-mails (name and colour, no logo). It changes how documents look, never what they say about findings, and the insurer pack is still signed by VRAS. A person you add as staff must already have a VRAS account.",
    ],
  },
  {
    title: "Configuration checks",
    body: [
      "The Configuration page shows how each machine is set up, from settings the agent reads: firewall, disk encryption, SSH root login, automatic updates, Defender on Windows, FileVault on a Mac and about 20 more. The agent only reads these settings and never changes anything. It is separate from Risks on purpose: a setting is not a vulnerability, so it never raises an alert or lands on Actions. Machines need agent 0.14.0 or newer; the rest show Not reporting yet.",
      "By check lists each check with how many machines fail, worst first; click one for why it matters, how to fix it and which machines fail. By machine lists the machines and what changed in the last 90 days. Could not tell means the agent was not allowed to read the setting; it is never counted as a pass. Some failures are fine by design, such as no host firewall on a cloud server that relies on the provider's firewall: note the reason for your auditor. Download CSV (analysts and admins) gives one row per machine and check with the fix for every failure.",
      "These are VRAS's own plain-language checks, not the CIS Benchmarks. Each shows the nearest CIS Controls v8 number as a pointer, but those numbers have not been checked, and a clean page does not mean you comply with CIS. The results also feed the Compliance packs and two answers in the Insurer pack.",
    ],
  },
  {
    title: "Compliance packs for audits",
    body: [
      "The Compliance page (analysts and admins) builds an evidence pack for Cyber Essentials, ISO 27001 (Annex A), PCI DSS or the HIPAA Security Rule. For each control it says whether VRAS can evidence it, can only evidence part of it, or cannot see it at all (shown as Not evidenced by VRAS, for example multi-factor sign-in or backups; firewall, malware and settings controls are partly evidenced from the Configuration page). Where VRAS can see something it adds plain checks, such as critical findings past their deadline, machines that stopped reporting, or operating systems the vendor no longer supports.",
      "Choose the framework, the period (30 to 365 days) and, if you like, one group. Print saves the page as a PDF from your browser; Download PDF makes a formatted file on the server; Download CSV gives the same rows for a spreadsheet. Each pack ends with a fingerprint (SHA-256 of the data) so you can show the numbers have not been altered afterwards. A pack supports an assessment; it is not a certification, and control numbers are written from general knowledge, so check them against the current standard. Every download is recorded in the audit log.",
    ],
  },
  {
    title: "Insurer evidence pack",
    body: [
      "The Insurer pack page (admins only) makes one dated page of plain answers to what cyber-insurance questionnaires usually ask: do you keep an inventory, does every system run a supported version, are critical and high patches installed within 30 days, are vulnerabilities attackers are using fixed, how fast are fixes made, are libraries checked, is admin access limited, are changes approved and logged, is a firewall on and the disk encrypted on every computer. Each answer is Yes, Partly, No, or Not evidenced by VRAS, with the numbers behind it. Questions VRAS cannot see (multi-factor sign-in, anti-malware, backups, network firewalls, e-mail filtering, encryption of data in databases and backups, training, an incident plan) are listed as not evidenced, so a blank is never read as a yes.",
      "Download PDF makes the one-page summary and Download signed file makes a .json copy. Send both to your broker or insurer. VRAS signs the pack, so anyone can open the Check a VRAS evidence pack page (it needs no account, at /verify-evidence), upload the .json file and see whether it is genuine and unchanged. A pack is dated and valid for 30 days; make a new one for each questionnaire. It reports what VRAS sees, not your whole security: it is not an audit or a guarantee, and you remain responsible for answering the questions it lists as not evidenced.",
    ],
  },
  {
    title: "Groups",
    body: [
      "Groups let you look at part of your fleet: Production, a customer, the laptops, a test lab. Admins create them on the Groups page and choose which machines belong to each; a machine can be in several. Then pick a group in the Group drop-down on Overview, Risks, Actions, Machines, Software and Report, and the page shows only those machines. The choice is kept in the address, so you can bookmark or share a filtered view.",
      "Deleting a group never deletes machines. The 30-day trend on Overview is kept for all machines together, so it is hidden while a group is chosen.",
    ],
  },
  {
    title: "Work through findings",
    body: [
      "Each finding is open, acknowledged, resolved or a false positive. Change the status on the Risks page after you update the software or decide the finding does not apply. Findings fixed by an update close on their own; resolved and false-positive ones are kept as history.",
    ],
  },
  {
    title: "Alerts",
    body: [
      'On the Alerts page create a rule such as "email me when a CRITICAL appears". Emails are sent only when the operator has configured email delivery; alerts are always recorded in the log.',
      "Below the rules, admins can add a chat or webhook alert: a message in Slack, Microsoft Teams, Discord, or any address that accepts JSON. Choose what to be told about (new findings at or above a severity, new findings CISA says are being exploited, a machine that stopped reporting, or exploit watch: a vulnerability you already have open that newly appears on CISA's exploited list or whose chance of being exploited jumps), then press Send test. The webhook address is a secret: VRAS shows only its end after you save. Webhook alerts need no e-mail setup. Only https addresses on public servers are allowed.",
      "Under Ticket destinations (admins) you tell VRAS where tickets go: a GitHub repository (a click opens GitHub's New issue page with everything filled in; nothing is stored but the name), a ticket webhook (Jira Automation, Zapier, n8n), or, if the owner of VRAS has switched it on, GitHub or Jira directly with an access token that VRAS keeps encrypted and never shows again. Every destination then appears as a Send to button under Create ticket on each Actions card.",
    ],
  },
  {
    title: "Remediation deadlines",
    body: [
      "The Report page has a Remediation speed section: how many open findings are past their deadline, how long fixes took (the middle one, and the time within which nine in ten were fixed), and how many were fixed on time. Deadlines start at 7 days for critical, 30 high, 90 medium, 180 low, and 14 for findings CISA says are being exploited. Admins can change them with Change deadlines.",
      'Only findings fixed by updating or removing the software, or marked resolved, count as fixes. Findings already open when history tracking began show "at least" their age and are left out of the timing figures. Export CSV gives one row per finding for a spreadsheet or an auditor.',
    ],
  },
  {
    title: "Saved reports",
    body: [
      "The Saved reports page gives you six spreadsheets (CSV files): open vulnerabilities, machines and their open findings, installed software, remediation deadlines with time to fix, hardware with end-of-support, and missing updates. Choose one, optionally a group, and press Download CSV. They open in Excel or Google Sheets.",
      "Admins can save a report and have it e-mailed every day, week or month to people in your organization, with the file attached. Mail goes out in the morning UTC. Send now e-mails it straight away; Edit changes it, and unticking Active pauses it. If an e-mail fails, the reason is shown on the report and VRAS tries again at the next daily run. Deleting a group also deletes the saved reports that were limited to it.",
    ],
  },
  {
    title: "Hardware and end of support",
    body: [
      "Press Details on a machine to see its manufacturer, model, serial number, processor, memory, disks, network card addresses, how long it has been running and whether it is waiting for a restart. These details come from the agent (version 0.3.0 or newer) with its normal hourly report; older agents only report the operating system. Nothing is collected beyond that list, and VRAS only reads: it changes nothing on the machine.",
      "A red or amber label next to a machine's operating system means the vendor has stopped, or is about to stop, giving it security updates. A machine in that state keeps accumulating vulnerabilities that can never be patched, so plan its upgrade or replacement. The dates come from a table we keep for Ubuntu, Debian, Red Hat family systems, Windows 10, Windows 11 and Windows Server; systems not in the table show no label. The Hardware and end-of-support report in Saved reports lists every machine with these details.",
    ],
  },
  {
    title: "Missing updates",
    body: [
      "The Updates column on Machines shows how many updates each machine's package manager says are waiting (on a Mac: Apple's Software Update plus Homebrew, with no security flag because Apple does not give one), and how many of them are security updates. Press Details to see the list: security updates first, and for each one the open findings it is known to fix (when your vendor's fixed version is reached) and how many other open findings on the same package it may also fix.",
      "This works for Debian, Ubuntu and Red Hat family machines (apt, dnf, yum) running agent version 0.4.0 or newer. VRAS only reads the list the machine already has; it never refreshes the package lists, and it installs nothing unless you switch on Update now for a machine (see below), so the answer is as fresh as the machine's own refresh (most systems do it daily). A dash means the machine does not report updates yet. On some Red Hat family systems the vendor publishes no security labels; the page then says it cannot tell which are security updates.",
      "Windows machines (agent version 0.5.0 or newer) are asked what Windows Update says is waiting, about every 6 hours. Each update shows its name, Microsoft's severity label, whether it needs a restart and the CVEs Microsoft says it fixes. VRAS says an update clears one of your findings only when Microsoft lists that CVE and the machine has it open. Drivers and Defender definition updates are not listed. VRAS only reads here: it installs nothing and hides nothing on Windows.",
    ],
  },
  {
    title: "Macs",
    body: [
      "On a Mac, open Terminal, run the command from Add machine > Mac (it asks for your password with sudo). The installer picks the right program for an Apple silicon or an Intel Mac, checks its SHA-256, registers the Mac and schedules an hourly report with launchd. To update it later run install-macos.sh --update-only; to remove it run install-macos.sh --uninstall (then delete the machine here too). The agent is not signed with an Apple certificate, so install it with this script, not by opening a browser download.",
      "VRAS lists Homebrew formulae and casks, apps in /Applications (Apple's own apps and apps a Homebrew cask installed are not listed twice), and Python packages, and matches them against known vulnerabilities. macOS itself is not matched against vulnerabilities (Apple publishes no machine-readable list), but the machine list shows when your macOS release stops getting security updates. Apple publishes no dates, so those dates are estimates from its habit of patching the latest three releases.",
      "Waiting updates come from Apple's Software Update and Homebrew (about every 6 hours). Apple does not say which updates are security fixes, so none are marked as security. Homebrew's list is only as fresh as its last brew update. Agent version 0.11.0 only reads. From 0.12.0 a Mac can also take Update now, but only if its owner opts in (see Update now, below): add --allow-jobs when you install, or run sudo /usr/local/bin/vras-agent allow-jobs later. Installing software and running scripts are not available for Macs yet.",
    ],
  },
  {
    title: "Update now (Linux, Windows and Mac, admins)",
    body: [
      "Off unless someone opts the machine in: sudo vras-agent allow-jobs on Linux (agent 0.6.0 or newer), or install.ps1 -AllowJobs as administrator on Windows (agent 0.7.0 or newer). Then, in Machines, Details, tick the waiting updates and press Update selected now. Preview only asks the machine to work out what it would do and change nothing.",
      "A request is only saved until an admin approves it on the Jobs page. With two or more admins in your organization, a different admin than the one who asked has to approve it. The machine picks an approved request up within about 5 to 10 minutes, upgrades only the packages you ticked (plus what they cannot work without), and reports the versions before and after.",
      "It restarts the machine only if you ask for that and its owner allowed it (see the next section), and it stops without changing anything if the update would install a new package (such as a new kernel), remove something or touch more than 100 packages (50 on a Mac). Requests that nobody approves expire after 24 hours. Every step is in the audit log.",
      "On Windows you tick either Windows updates (named by KB number) or apps that winget can upgrade, one kind per request. Windows updates that need someone to answer a question or accept a licence are skipped and say so. By opting a PC in you accept winget's package and source agreements for the upgrades it runs.",
      "On a Mac (agent 0.12.0 or newer) you tick either Homebrew packages (formulae and casks) or Apple updates, one kind per request. Run sudo /usr/local/bin/vras-agent allow-jobs on it first (add --allow-reboot to let a job restart it). Homebrew runs as the account that owns Homebrew, plans first, only upgrades what you named and leaves old versions in place. A cask that needs an administrator password, or whose app is open, fails with a clear message. Apple updates that need no restart (Safari, Command Line Tools) are reliable; macOS system updates are best effort and on Apple silicon usually need an administrator's password, which a background job does not have, so install those from System Settings. Use Preview only first.",
    ],
  },
  {
    title: "Maintenance windows, restarts and retries (admins)",
    body: [
      "On the Maintenance page an admin sets when approved updates may run: choose the days, a start time, how long the window stays open, a time zone, and whether it covers every machine or one group. A machine under a window only gets real update requests while a window is open; one approved earlier waits and the Jobs page says when it opens. Previews are never held back. Machines need agent 0.8.0 or newer to follow windows.",
      "When a window is closed, the confirmation box for a request offers Run now even outside the window. Use it for an urgent fix; the choice is written to the audit log.",
      "Restarting is off unless the machine's owner turns it on: sudo vras-agent allow-jobs --allow-reboot on Linux, install.ps1 -AllowJobs -AllowReboot on Windows. After that the confirmation box offers Restart afterwards if the update needs it. The machine restarts only when the update says it must, after a 10 minute warning on screen that can be cancelled (sudo shutdown -c on Linux, shutdown /a on Windows).",
      "You can also let a request try again by itself (up to 3 attempts, 30 minutes apart). Only temporary failures are retried, such as a busy package manager, no network connection or a failed download. A refusal or a real install error is not. On the Jobs page, Try again saves a new request for a failed or expired one; it needs approval like any other.",
    ],
  },
  {
    title: "Update policies and rings (admins)",
    body: [
      "A policy on the Policies page lets VRAS ask for updates by itself. Pick up to five rings, which are groups of machines (for example Canary, then Everyone). Ring 1 gets a waiting update first. The next ring only gets that exact update once the previous ring has installed it on enough machines (you choose the percentage) and after a wait you choose in days. If too many fail, the roll-out pauses and the policy's Status says which update is held and why.",
      "Choose security updates only or all waiting updates, list packages never to touch (end a name with * for a prefix, for example linux-image*), and whether to restart if needed or try again after a temporary failure. Machines must have opted in to update-now, and every request follows maintenance windows.",
      "By default each request waits on the Jobs page for an admin (it shows the policy's name), and any admin can approve it. For security updates only, a policy can approve by itself. When your organization has two or more admins, a second admin has to confirm that on the Policies page, and again after any change to the policy. Everything is in the audit log.",
      "A policy asks for each update version at most once per machine, so a failed update is never retried in a loop. You can still ask again by hand, or use Try again on the Jobs page.",
    ],
  },
  {
    title: "Installing and removing software (admins)",
    body: [
      "The Software catalog page is the list of programs your admins have approved. For each one you give the exact package name for each kind of machine: apt (Debian, Ubuntu), dnf (Red Hat, Rocky, Alma) and winget id (Windows). Only programs on this list can ever be sent to a machine; nobody can type a package name on the spot.",
      "Choose Install or Remove on a program, then pick machines or a whole group. VRAS makes one request per machine, using the right package name for each, and tells you which machines it left out and why (not set up, not reporting, agent older than 0.9.0, or no package name for that system). Previews run at once and change nothing. Real requests wait for approval on the Jobs page; when a group is involved, Approve all approves the whole batch. With two or more admins, someone other than the person who asked has to approve.",
      "Installing leaves an existing copy alone (it never upgrades it) and stops if the plan would remove or downgrade anything or touch more than 60 packages. Removing takes only the named program: if anything else would be removed with it, that machine stops and changes nothing. Settings and personal files are not deleted. On Windows, apps installed for one user only may not be seen by the agent, which runs as the system. Everything follows maintenance windows and is in the audit log.",
    ],
  },
  {
    title: "Running scripts on machines (admins)",
    body: [
      "The Scripts page is a library of saved scripts: bash for Linux machines and PowerShell for Windows machines. Only a saved script can be run; nobody can type one on the spot. Never put passwords, keys or tokens in a script: its text is stored in VRAS and sent to the machines. Scripts take no arguments and cannot ask questions.",
      "A new script, and every change to its text, has to be approved on the Scripts page before it can run for real. When your organization has two or more admins, someone other than the person who last changed it has to approve it. With one admin, that admin approves their own change. Changing only the name or description does not need approving again. Before it is approved you can still run a preview: the machine checks the script for typing mistakes and runs nothing.",
      "Each run is then asked for on one or more machines (or a whole group) and approved on the Jobs page like any other request, by a second admin when there are two or more. The exact script text and its fingerprint are signed, and the machine checks both before running it. A machine takes scripts only when its owner switched that on, separately from updates: sudo vras-agent allow-jobs --allow-scripts on Linux, install.ps1 -AllowJobs -AllowScripts on Windows (agent 0.10.0 or newer). Running allow-jobs again without the flag turns it off.",
      "The script runs once, as root or the system account, with no input and a short list of environment variables. It is stopped when the time limit you chose (30 seconds to 15 minutes) is up. A script is never repeated automatically and VRAS never restarts a machine because of one. The Jobs page shows the exit code and the end of what the script printed (the last 4,000 characters), with anything that looks like a password or token hidden. That hiding is a safety net, not a guarantee: do not make a script print secrets. Everything is in the audit log, with the script's name and fingerprint but not its text.",
    ],
  },
  {
    title: "People and roles",
    body: [
      "Under Settings, Team, admins can invite colleagues by e-mail, change roles and remove people. The invited person signs up or signs in with that same e-mail address and accepts the invitation. An organization always keeps at least one admin.",
      "Viewers can look but not change anything, and cannot download or export (no CSV, report download or ticket hand-off); analysts can also change finding status, download and export; admins can also manage machines, people and settings.",
    ],
  },
  {
    title: "Plans and billing",
    body: [
      "The Subscription page in the sidebar shows your plan and how many machines you use. The Free plan covers a small number of machines; Pro raises the limit. Admins upgrade with the Upgrade to Pro button and pay by card in a secure window run by Paddle, our payment provider, which also sends the invoices and handles tax. VRAS never sees your card.",
      "Admins use Manage billing to update the card, download invoices or cancel. After you cancel you keep Pro until the period you paid for ends, then the organization returns to Free. Your data is kept. If a payment fails the plan stays active while the card is retried and you get an e-mail. Machines above the Free limit keep reporting, but new ones cannot be added until you are back under it. If a service provider manages your organization, the page says so and shows your machines against their shared pool; ask them about your plan.",
    ],
  },
  {
    title: "Reports and weekly e-mail",
    body: [
      "The Report page makes a one-page summary for managers or auditors: use Print / Save as PDF. Admins also get a short summary e-mail every Monday; switch it off under Settings, Organization.",
    ],
  },
  {
    title: "Sign in with Google or GitHub",
    body: [
      "If your administrator has switched it on, the sign-in page shows Continue with Google and Continue with GitHub. Use the same email address your invitation was sent to: if it matches, you land in your organization's invitation as usual. A first sign-in with a new address creates a new account, so you can then create your own organization.",
      "An invitation can only be accepted from an email address the provider has confirmed. If you see that your provider has not verified the address, confirm it with Google or GitHub first, or sign in with email and password instead. Two-factor sign-in, if you turned it on, is still asked for after a social sign-in.",
    ],
  },
  {
    title: "API keys",
    body: [
      "Under Settings, API keys, admins can create read-only keys. A script, spreadsheet or other tool sends the key with each request and can then read your machines, findings, software, actions, groups, deadlines and reports, without anyone's password. A key cannot change anything and cannot see people, billing or settings.",
      "The key is shown once when you create it; VRAS keeps only a fingerprint. Choose an expiry (90 days is a good default), give each tool its own key so you can revoke one without breaking the others, and press Revoke if a key might have leaked. The list shows when each key was last used. Creating and revoking keys is recorded in the audit log.",
    ],
  },
  {
    title: "Your data",
    body: [
      "Admins can download everything VRAS holds about the organization, or delete the organization completely, under Settings, Organization. The Audit log tab shows who did what and when.",
    ],
  },
  {
    title: "Password",
    body: [
      'Use "Change password" in the sidebar while signed in. If you forgot it, choose "Forgot password?" on the sign-in page and follow the emailed link.',
      "For extra safety turn on two-factor sign-in under Settings, My security. You will then need a 6-digit code from an authenticator app each time you sign in.",
    ],
  },
  {
    title: "Limits to know",
    body: [
      "Only vulnerabilities published in 2023 or later are matched. The agent reports installed software once an hour; it does not scan your network. A machine that has not reported for 2 days is marked as not reporting, because its findings may be out of date. Patched-by-vendor filtering covers Debian, Ubuntu and Kali.",
    ],
  },
];

export function Help() {
  return (
    <div className="max-w-3xl">
      <PageHeader title="Help" subtitle="How VRAS works and how to use it" />
      <div className="space-y-4">
        {SECTIONS.map((s) => (
          <section key={s.title} className="card p-4">
            <h2 className="mb-2 text-base font-semibold">{s.title}</h2>
            {s.body.map((p) => (
              <p key={p} className="mb-2 text-sm text-slate-700 last:mb-0">
                {p}
              </p>
            ))}
          </section>
        ))}
      </div>
    </div>
  );
}
