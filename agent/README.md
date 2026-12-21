# VRAS Agent

A small program that runs on each monitored machine, lists the installed software, and uploads that list to the VRAS server over HTTPS. The server does all the vulnerability matching and scoring; the agent only collects.

## What it collects

| Platform | Sources |
|---|---|
| Linux | `dpkg` (Debian/Ubuntu), `rpm` (RHEL/Fedora/SUSE), `pip` (system Python), `npm` (global packages, 0.13.0), running kernel version |
| Windows | Registry "Uninstall" keys (64-bit and 32-bit views), `npm` (global packages, 0.13.0), OS build number |
| macOS (0.11.0, jobs from 0.12.0) | Homebrew formulae and casks (`brew`), apps in /Applications (`app`, from Info.plist), Python packages; macOS's own version for the end-of-support label (not matched against CVEs) |

From version 0.3.0 the agent also sends **system details** (manufacturer, model, serial number, processor, memory, disks, network card addresses, uptime, restart pending; Linux from `/proc` and `/sys`, Windows from PowerShell CIM and the registry). From version 0.4.0 on Linux it sends the **updates waiting** in apt, dnf or yum (names, installed and available versions, whether each is a security update). From version 0.5.0 on Windows it sends the updates waiting in **Windows Update** (KB number, title, Microsoft severity, restart needed, CVEs Microsoft lists), asking at most every 6 hours; it only reads, and never downloads, installs or hides an update. Both are read-only: the agent never runs `apt update`, and (unless update-now is switched on, below) installs and changes nothing; if either part fails the package list is still uploaded. `run --dry-run` prints exactly what would be sent, including the `system` and `updates` blocks.

**Update now (Linux, version 0.6.0, off by default).** `sudo vras-agent allow-jobs` pins the server's job-signing public key in `agent.json` and starts `vras-agent-jobs.timer` (every 5 minutes: `vras-agent jobs` asks the server for an approved job). `--revoke` undoes it; `install.sh --allow-jobs` does it at install time. A job is obeyed only if its Ed25519 signature verifies against the pinned key (checked in plain Python, `agent/shared/ed25519.py`), it names this machine, it has not expired, it has exactly the expected shape (at most 20 plain package names) and it has not run before. It then upgrades only the named, already-installed packages with `apt-get install --only-upgrade --no-remove` or `dnf upgrade`, after simulating first and refusing any plan that installs new packages other than plain libraries (names starting with `lib`, at most 15; agent 0.14.4) such as a new kernel, removes, downgrades or touches more than 100 packages (50 until agent 0.14.4); it reboots only as described under version 0.8.0 below. **Update now on Windows (version 0.7.0).** `install.ps1 -AllowJobs` (or `vras-agent.exe allow-jobs` as administrator) does the same and creates the scheduled task "VRAS Agent Jobs" (every 5 minutes, SYSTEM). Two job kinds: `install_windows_updates` (named KB numbers; Windows Update Agent through PowerShell with the names passed in an environment variable; refuses updates that need user input or an unaccepted licence; never restarts) and `winget_upgrade` (named, already-installed apps that `winget upgrade` lists; `--exact --silent`, one at a time; opting in accepts winget's agreements). **Update policies (item 16) need no agent change**: the server decides, from the waiting updates the agent already reports, which machine to ask next and creates ordinary signed jobs. **Version 0.8.0** adds three things on the same channel. (1) Signed lifetime: a job waiting for a maintenance window can be valid for up to 9 days (the server signs the window's end); the agent reports `job_level` 2 so the server knows it understands that. (2) Restart: a job may carry `reboot: "if_needed"` in its signed parameters; the agent restarts only after a successful real run that says a restart is needed, and only when `allow-jobs --allow-reboot` (Windows: `install.ps1 -AllowJobs -AllowReboot`; `install.sh --allow-jobs --allow-reboot`) stored `allow_reboot` in `agent.json`; it runs `shutdown -r +10` or `shutdown.exe /r /t 600` so the person at the machine has ten minutes and can cancel. (3) Retry: a failed result carries `retryable: true` when nothing changed and the output shows a busy package manager, no network or a failed download (`transient()`), and the server may then send the job again 30 minutes later. The Windows .exe also now reports winget-upgradable apps in the waiting list, and the entry point passes the updates collector (0.5.0 and 0.6.0 builds omitted it). **Version 0.9.0 (item 17)** adds two job kinds on the same channel, reported as `job_level` 3: `install_software` and `remove_software`. The names come from the administrators' catalog on the server and are signed like any other job; the agent still checks that each is a plain package name. Linux: simulate first, install leaves installed packages alone and refuses plans that remove or downgrade anything or touch more than 60 packages; remove stops if any other package would be removed (no purge, no autoremove). Windows: `winget install --id ID --exact --source winget --silent` and `winget uninstall --id ID --exact --silent`, judged by what is installed afterwards. No new options or timers. **Version 0.10.0 (item 18)** adds one job kind, `run_script`, reported as `job_level` 4, and a separate opt-in: `allow-jobs --allow-scripts` (`install.sh --allow-jobs --allow-scripts`; Windows `install.ps1 -AllowJobs -AllowScripts`) stores `allow_scripts` in `agent.json`; any later allow-jobs without the flag, or `--revoke`, clears it, and the claim tells the server which it is. The signed parameters are exactly `{shell, script, sha256, dry_run, timeout}`; the agent refuses the job unless scripts are on, the shell is `bash` (Linux) or `powershell` (Windows), the text is 1 to 8,000 characters without NUL, the SHA-256 matches the text, and the time limit is 10 to 900 seconds. It writes the script to a private folder, runs it with empty input and a short environment (Linux: `/bin/bash --noprofile --norc`; Windows: `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File`), stops the process group at the time limit, deletes the folder, and reports `Exit code N in X s` with the last 4,000 characters of output after hiding secret-looking text (`shared/masking.py`, identical to the server copy). A preview only checks syntax (`bash -n`, the PowerShell parser). A script is never retried and never restarts the machine.

**Configuration checks (0.14.0, read-only, always on).** On every run the agent also reads about 30 security-relevant settings and sends only a check id, a verdict (`pass`, `fail`, `unknown`, `na`) and one short line of evidence (at most 200 characters). Linux (12): SSH root login, password logins and empty passwords from `sshd -T` or `sshd_config`, host firewall (ufw, firewalld, nftables), root disk encryption (LUKS), automatic security updates, SELinux or AppArmor, telnet-style services, extra uid 0 accounts, empty passwords in `/etc/shadow`, time sync, ASLR. Windows (11), from one read-only PowerShell script: firewall profiles, Defender real-time protection and definition age, BitLocker, SMBv1, UAC, RDP network-level authentication, automatic sign-in, Secure Boot, Guest account, update policy. macOS (7): FileVault, firewall, Gatekeeper, System Integrity Protection, Remote Login, automatic updates, Guest account. It never changes a setting, runs no network scan, and a check it cannot read (for example without root) is `unknown`, never a guess. The words, the fix steps and the CIS Controls pointers live on the server (`server/app/services/config_checks.py`); `agent/tests/test_config_checks.py` and `server/tests/test_config_checks.py` keep the two lists identical. `run --dry-run` prints the `config` block. These are our own checks, not the CIS Benchmarks.

Each entry is `{name, version, install_source, vendor?, source_package?}`. The agent sends **names and versions only**: no files, no user data, no environment variables.

`source_package` is the upstream package a distro package was built from, sent only when it differs from `name` (Ubuntu's `libssl3t64` → `openssl`, `libc6` → `glibc`). Distro package names rarely match NVD product names, so the server's CVE matcher uses this field first. On a stock Ubuntu 24.04 machine, about 86% of dpkg packages carry one.

## Commands

```
vras-agent register --server https://HOST/api/v1     # once per machine (token via VRAS_ORG_TOKEN)
vras-agent run                                        # collect + upload (the timer/task calls this)
vras-agent run --dry-run                              # collect and print JSON; uploads nothing
vras-agent -v run                                     # verbose logging
vras-agent scan-paths add /srv/myapp                  # opt in: read this project's dependency files (0.13.0)
vras-agent scan-paths list|remove FOLDER|clear        # list needs no root; the others do
vras-agent run --dry-run --scan-path /srv/myapp       # try a folder without saving it
```

**Project dependency files (0.13.0, opt-in).** Nothing is read until the owner adds a folder (or installs with `--scan-path` / `-ScanPath`). The agent reads only `requirements*.txt` (exact `==` pins), `Pipfile.lock`, `poetry.lock`, `package-lock.json` (v1-v3), `go.sum`, `Cargo.lock` (registry crates) and `pom.xml` (fixed and simple `${property}` versions; DOCTYPE/entities refused), walking at most 6 levels and 100 files (5 MB each), never following symbolic links, skipping `node_modules`, `.git`, `vendor`, virtual environments and similar. It sends library names, versions and the folder, at most 3000 per machine, and never file contents. At most 20 folders, whole drives refused. npm global packages are read from the `package.json` files in the usual global `node_modules` folders; `npm` itself is never run.

Exit codes: `0` ok, `1` error, `2` nothing collected, `3` server rejected credentials.

## Try it from source

```bash
pip install -r agent/requirements-dev.txt
python -m pytest agent/tests -v                # run from the repo root (vras/)
python -m agent.linux.agent run --dry-run      # see what this machine would report
```

## Build a binary

PyInstaller can't cross-compile, so build each binary on its own OS. Use a **clean virtualenv**: building from a system Python full of other packages produces an oversized, sometimes broken binary.

```bash
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r agent/requirements-dev.txt
pyinstaller --onefile --name vras-agent --paths . agent/entry_linux.py     # Linux  -> dist/vras-agent
pyinstaller --onefile --name vras-agent --paths . agent/entry_windows.py   # Windows -> dist/vras-agent.exe
```

The GitHub Actions workflow (`.github/workflows/agent-ci.yml`) does both builds automatically and attaches the binaries to each run.

## Releases

Tagging `agent-vX.Y.Z` (must equal `agent/shared/version.py`) runs `.github/workflows/agent-release.yml`: tests, builds each binary on its own OS (the Windows `.exe` carries a version resource so Explorer shows publisher, description and version), runs the built program (`--version` and a real `run --dry-run`), publishes `vras-agent.exe`, `vras-agent-linux`, `install.ps1`, `install.sh` and `SHA256SUMS` as a GitHub Release, and records a build attestation (`gh attestation verify vras-agent.exe --repo rootseeker001/VRAS`). The same build and smoke test runs on every change to `agent/` (Agent CI).

## Install on a machine

1. In the dashboard, generate a one-time org token (Settings → Add Machine).
2. Linux:
   ```bash
   sudo VRAS_SERVER=https://HOST/api/v1 VRAS_ORG_TOKEN=vras_org_xxx ./agent/linux/install.sh ./vras-agent
   ```
   Windows (elevated PowerShell): copy the command from the dashboard. It downloads `install.ps1` from the latest release and runs it; the script downloads `vras-agent.exe`, checks its SHA-256 against `SHA256SUMS`, installs it, registers the machine and schedules the hourly task:
   ```powershell
   Invoke-WebRequest -UseBasicParsing https://github.com/rootseeker001/VRAS/releases/latest/download/install.ps1 -OutFile install.ps1
   powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Server https://HOST/api/v1 -OrgToken vras_org_xxx
   ```
   Offline machine or your own build: add `-Binary .\vras-agent.exe`. Update later: `.\install.ps1 -UpdateOnly` (keeps the registration). Remove: `.\install.ps1 -Uninstall`, then delete the machine in the dashboard.

The installer registers the machine and schedules an hourly run (systemd timer / Scheduled Task). The checksum protects against a damaged or swapped download; it comes from the same release, so for stronger assurance verify the build attestation (see Releases).

### Windows code signing

Without a signature Windows shows "unknown publisher" and SmartScreen's "Windows protected your PC" (More info, Run anyway), and some antivirus products are suspicious of unsigned PyInstaller programs. Options, as of late 2026:

- **Azure Artifact Signing** (about $10 a month, the cheapest) is open to individuals only in the USA and Canada and to organizations in the USA, Canada, the EU and the UK, so it is not an option from Pakistan today.
- **A standard (OV) code-signing certificate** from a certificate authority (roughly $130 to $300 a year) works anywhere. Since 2023 the key must live in a hardware token or a cloud signing service, which also works from GitHub Actions. Even signed, SmartScreen reputation builds slowly with downloads.
- **SignPath Foundation** signs open-source projects for free, but needs an OSI licence and no proprietary parts, so it only fits if the agent is published as its own open-source project.
- Meanwhile: customers can verify the checksum or the build attestation, and companies can allow-list the file by its SHA-256 hash.

## Security notes

- The agent token is stored at `/etc/vras/agent.json` (Linux, mode 0600) or `%ProgramData%\vras\agent.json` (Windows, SYSTEM + Administrators only). Anyone who can read it can submit inventory as that machine.
- `http://` server URLs are refused unless the host is `localhost` or `--allow-insecure` is passed.
- The org token is read from `VRAS_ORG_TOKEN` rather than a flag so it doesn't appear in process listings.
- Retries happen only for network errors, 429, and 5xx. A 401/403 fails immediately (exit 3).

## Known limitations

- **macOS (0.11.0 reads; 0.12.0 adds update now)**: Homebrew formulae and casks (`brew info --json=v2 --installed`, run as the owner of the Homebrew folder because Homebrew refuses root), apps in /Applications (Info.plist), Python packages, `system_profiler` hardware and Software Update plus `brew outdated` waiting updates. macOS itself is not matched against CVEs. Install with `install-macos.sh` (checks SHA-256, picks Apple silicon or Intel, launchd daemon, `--update-only`, `--uninstall`); the binaries are ad-hoc signed, not notarized. Tested with captured output, not on a real Mac yet. **Update now (0.12.0, job level 5, opt-in with `sudo /usr/local/bin/vras-agent allow-jobs [--allow-reboot]` or `install-macos.sh --allow-jobs`)**: `brew_upgrade` upgrades the named Homebrew formulae and casks (as the Homebrew owner, planned first with `--dry-run`, old versions kept) and `install_apple_updates` runs `softwareupdate -i LABEL` for the named labels (never `-R`/`-a`); macOS system updates are best effort and often need an administrator's password on Apple silicon. Installing software, scripts and policies do not apply to Macs yet.
- **Windows**: CI builds the `.exe` on `windows-latest`, runs it (a real read of that machine's installed software) and parses `install.ps1`. What CI cannot do is run `install.ps1` end to end (Scheduled Task, SYSTEM account, icacls) against a real server: test that on a throwaway Windows machine or VM before the first customer.
- `install.sh` was syntax-checked but not run against a live systemd host. The update-now commands (`allow-jobs`, `jobs`) and the apt/dnf plan parsers are tested with scripted output only.
- Even with `source_package`, names don't always line up with NVD products (vendor/product pairs, renamed projects). The rest of that gap is the Phase 3 CPE-matching problem.
- pip packages have no source-package concept; their names usually match NVD well enough.
