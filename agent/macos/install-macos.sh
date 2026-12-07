#!/bin/bash
# VRAS macOS agent installer: install, update or remove. Works with the bash 3.2 that ships with every Mac.
#
#   curl -fsSL https://github.com/rootseeker001/VRAS/releases/latest/download/install-macos.sh -o install-macos.sh
#   sudo VRAS_SERVER=https://your-app.onrender.com/api/v1 VRAS_ORG_TOKEN=vras_org_xxxxxxxx bash ./install-macos.sh
#
# What it does: downloads the released agent for this Mac (Apple silicon or Intel), checks its SHA-256 against the
# release's SHA256SUMS, installs it to /usr/local/bin/vras-agent, registers this Mac with your VRAS server, and
# schedules an hourly inventory run with launchd (a LaunchDaemon, as root, so it can read every app).
#
# Options
#   --update-only        replace the program with a newer release; keep the registration and schedule
#   --uninstall          remove the schedule, the program and the saved credentials from this Mac
#                        (delete the machine in the VRAS dashboard too, so its token stops working)
#   --version X.Y.Z      install that release instead of the latest
#   --binary PATH        install this file instead of downloading (offline Macs, or a build you made yourself)
#   --allow-jobs         also switch on "update now" for this Mac (the same as running `vras-agent allow-jobs`
#                        afterwards): an admin can then order approved Homebrew and Apple updates from the dashboard
#   --allow-reboot       with --allow-jobs: also let such a job restart this Mac, after a 10 minute warning
#   --scan-path FOLDER   (repeatable) let VRAS read the dependency files of one of your own projects in that folder
#                        (requirements.txt, package-lock.json, go.sum, pom.xml ...) for the Packages page. Off unless
#                        you name a folder; later: sudo vras-agent scan-paths add|remove|list|clear [FOLDER]
#   (saved scripts are not available on Macs yet, so there is no --allow-scripts here)
#
# The agent is not signed with an Apple Developer certificate (that costs money), so macOS Gatekeeper would stop it if
# a web browser had downloaded it. This script downloads with curl (which sets no quarantine mark) and clears the mark
# anyway. By default it only READS this Mac: installed Homebrew packages, apps, hardware, waiting updates. Update-now
# is a separate, opt-in switch (--allow-jobs).
set -euo pipefail

RELEASE_BASE="${VRAS_RELEASE_BASE:-https://github.com/rootseeker001/VRAS/releases}"
ROOT="${VRAS_ROOT:-}"   # only for the installer's own tests: puts every file under a scratch folder
BIN="$ROOT/usr/local/bin/vras-agent"
PLIST="$ROOT/Library/LaunchDaemons/com.vras.agent.plist"
LOG="$ROOT/var/log/vras-agent.log"
CONFIG_DIR="$ROOT/etc/vras"
LABEL="com.vras.agent"
JOBS_LABEL="com.vras.agent.jobs"   # the 5-minute job poller that `vras-agent allow-jobs` creates
JOBS_PLIST="$ROOT/Library/LaunchDaemons/$JOBS_LABEL.plist"

MODE=install
VERSION=latest
SRC=""
ALLOW_JOBS=0
ALLOW_REBOOT=0
SCAN_PATHS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --update-only) MODE=update ;;
    --uninstall) MODE=uninstall ;;
    --version) [ $# -ge 2 ] || { echo "--version needs a number, e.g. 0.11.0" >&2; exit 1; }; VERSION="$2"; shift ;;
    --binary) [ $# -ge 2 ] || { echo "--binary needs a file path" >&2; exit 1; }; SRC="$2"; shift ;;
    --allow-jobs) ALLOW_JOBS=1 ;;
    --allow-reboot) ALLOW_REBOOT=1 ;;
    --scan-path) [ $# -ge 2 ] || { echo "--scan-path needs a folder" >&2; exit 1; }; SCAN_PATHS+=("$2"); shift ;;
    --allow-scripts)
      echo "Saved scripts are not available on macOS yet (--allow-jobs and --allow-reboot are)." >&2; exit 1 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
  shift
done

if [ "$ALLOW_REBOOT" = 1 ] && [ "$ALLOW_JOBS" = 0 ]; then
  echo "--allow-reboot only works together with --allow-jobs." >&2; exit 1
fi

[ "$(uname -s)" = "Darwin" ] || { echo "This installer is for macOS. On Linux use install.sh." >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "Please run as root (sudo)." >&2; exit 1; }

stop_agent() {
  launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
}

if [ "$MODE" = uninstall ]; then
  stop_agent
  launchctl bootout "system/$JOBS_LABEL" >/dev/null 2>&1 || true
  rm -f "$PLIST" "$JOBS_PLIST" "$BIN" "$LOG"
  rm -rf "$CONFIG_DIR"
  echo "VRAS agent removed from this Mac. Delete the machine in the VRAS dashboard too, so its token stops working."
  exit 0
fi

if [ "$MODE" = install ]; then
  : "${VRAS_SERVER:?Set VRAS_SERVER to the API base URL, e.g. https://host/api/v1}"
  : "${VRAS_ORG_TOKEN:?Set VRAS_ORG_TOKEN to the one-time token from the dashboard (Machines > Add machine)}"
fi

# Which program: Apple silicon or Intel? A shell running under Rosetta says x86_64 on an Apple silicon Mac, so ask the hardware.
if [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = "1" ]; then
  ASSET=vras-agent-macos-arm64
else
  ASSET=vras-agent-macos-x86_64
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if [ -z "$SRC" ]; then
  if [ "$VERSION" = latest ]; then
    BASE="$RELEASE_BASE/latest/download"
  else
    BASE="$RELEASE_BASE/download/agent-v$VERSION"
  fi
  echo "Downloading $ASSET ($VERSION)..."
  curl -fsSL "$BASE/SHA256SUMS" -o "$TMP/SHA256SUMS"
  curl -fsSL "$BASE/$ASSET" -o "$TMP/$ASSET"
  WANT="$(awk -v a="$ASSET" '$2 == a { print $1 }' "$TMP/SHA256SUMS" | head -n 1)"
  [ -n "$WANT" ] || { echo "SHA256SUMS has no entry for $ASSET; refusing to install." >&2; exit 1; }
  HAVE="$(shasum -a 256 "$TMP/$ASSET" | awk '{ print $1 }')"
  if [ "$WANT" != "$HAVE" ]; then
    echo "The download does not match its published SHA-256 (wanted $WANT, got $HAVE); refusing to install." >&2
    exit 1
  fi
  echo "SHA-256 matches the release."
  SRC="$TMP/$ASSET"
fi
[ -f "$SRC" ] || { echo "Agent binary not found at $SRC" >&2; exit 1; }

stop_agent
mkdir -p "$(dirname "$BIN")"
install -m 0755 "$SRC" "$BIN"
xattr -d com.apple.quarantine "$BIN" >/dev/null 2>&1 || true
# Apple silicon will not run a program with no signature at all. Released builds are signed ad hoc already; this only
# covers a build made some other way.
codesign -v "$BIN" >/dev/null 2>&1 || codesign --force --sign - "$BIN" >/dev/null 2>&1 || true

echo "Installed: $("$BIN" --version)"

if [ "$MODE" = install ]; then
  # The org token goes in the environment, not the command line, so it never shows in `ps` for other users.
  VRAS_ORG_TOKEN="$VRAS_ORG_TOKEN" "$BIN" register --server "$VRAS_SERVER"
  for folder in ${SCAN_PATHS[@]+"${SCAN_PATHS[@]}"}; do
    "$BIN" scan-paths add "$folder" || echo "Could not add $folder; fix the message above, then run: sudo $BIN scan-paths add $folder" >&2
  done
fi

mkdir -p "$(dirname "$PLIST")" "$(dirname "$LOG")"
cat > "$PLIST" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/vras-agent</string>
    <string>run</string>
  </array>
  <key>StartInterval</key><integer>3600</integer>
  <key>RunAtLoad</key><true/>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key><string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>StandardOutPath</key><string>/var/log/vras-agent.log</string>
  <key>StandardErrorPath</key><string>/var/log/vras-agent.log</string>
  <key>Nice</key><integer>10</integer>
  <key>ProcessType</key><string>Background</string>
</dict>
</plist>
PLISTEOF
chown root:wheel "$PLIST" 2>/dev/null || true
chmod 644 "$PLIST"
if command -v plutil >/dev/null 2>&1; then
  plutil -lint "$PLIST" >/dev/null || { echo "The launchd file is not valid; not starting it." >&2; exit 1; }
fi

launchctl bootstrap system "$PLIST" || echo "Could not start the schedule; try: sudo launchctl bootstrap system /Library/LaunchDaemons/$LABEL.plist" >&2

if [ "$ALLOW_JOBS" = 1 ]; then
  if [ "$ALLOW_REBOOT" = 1 ]; then
    "$BIN" allow-jobs --allow-reboot || { echo "Installed, but switching on update-now failed. Fix the message above, then run: sudo $BIN allow-jobs" >&2; exit 1; }
  else
    "$BIN" allow-jobs || { echo "Installed, but switching on update-now failed. Fix the message above, then run: sudo $BIN allow-jobs" >&2; exit 1; }
  fi
fi

echo "Done. The first report is being sent now, then every hour."
echo "Log: /var/log/vras-agent.log"
