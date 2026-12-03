# VRAS Agent

A small program that runs on each monitored machine, lists the installed software, and uploads that list to the VRAS server over HTTPS. The server does all the vulnerability matching and scoring; the agent only collects.

## What it collects

| Platform | Sources |
|---|---|
| Linux | `dpkg` (Debian/Ubuntu), `rpm` (RHEL/Fedora/SUSE), `pip` (system Python), running kernel version |
| Windows | Registry "Uninstall" keys (64-bit and 32-bit views), OS build number |

Each entry is `{name, version, install_source, vendor?, source_package?}`. The agent sends **names and versions only**: no files, no user data, no environment variables.

`source_package` is the upstream package a distro package was built from, sent only when it differs from `name` (Ubuntu's `libssl3t64` → `openssl`, `libc6` → `glibc`). Distro package names rarely match NVD product names, so the server's CVE matcher uses this field first. On a stock Ubuntu 24.04 machine, about 86% of dpkg packages carry one.

## Commands

```
vras-agent register --server https://HOST/api/v1     # once per machine (token via VRAS_ORG_TOKEN)
vras-agent run                                        # collect + upload (the timer/task calls this)
vras-agent run --dry-run                              # collect and print JSON; uploads nothing
vras-agent -v run                                     # verbose logging
```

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

## Install on a machine

1. In the dashboard, generate a one-time org token (Settings → Add Machine).
2. Linux:
   ```bash
   sudo VRAS_SERVER=https://HOST/api/v1 VRAS_ORG_TOKEN=vras_org_xxx ./agent/linux/install.sh ./vras-agent
   ```
   Windows (elevated PowerShell):
   ```powershell
   .\agent\windows\install.ps1 -Server https://HOST/api/v1 -OrgToken vras_org_xxx -Binary .\vras-agent.exe
   ```

The installer registers the machine and schedules an hourly run (systemd timer / Scheduled Task).

## Security notes

- The agent token is stored at `/etc/vras/agent.json` (Linux, mode 0600) or `%ProgramData%\vras\agent.json` (Windows, SYSTEM + Administrators only). Anyone who can read it can submit inventory as that machine.
- `http://` server URLs are refused unless the host is `localhost` or `--allow-insecure` is passed.
- The org token is read from `VRAS_ORG_TOKEN` rather than a flag so it doesn't appear in process listings.
- Retries happen only for network errors, 429, and 5xx. A 401/403 fails immediately (exit 3).

## Known limitations

- **macOS** is not collected yet (the schema allows it; we'd add a `brew`/`system_profiler` collector).
- **Windows** is only partly verified. The registry-parsing logic is unit-tested, but the live registry reader, the `.exe` build, and `install.ps1` have **not been run on a real Windows machine yet** (they were written and tested from a Linux sandbox). The CI workflow will test and build on `windows-latest` the first time you push; test `install.ps1` on a throwaway VM before any real machine.
- `install.sh` was syntax-checked but not run against a live systemd host.
- Even with `source_package`, names don't always line up with NVD products (vendor/product pairs, renamed projects). The rest of that gap is the Phase 3 CPE-matching problem.
- pip packages have no source-package concept; their names usually match NVD well enough.
