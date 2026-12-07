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
#
# The agent is not signed with an Apple Developer certificate (that costs money), so macOS Gatekeeper would stop it if
# a web browser had downloaded it. This script downloads with curl (which sets no quarantine mark) and clears the mark
# anyway. It only READS this Mac: installed Homebrew packages, apps, hardware, waiting updates. Mac "update now" jobs
# come in a later version.
set -euo pipefail

RELEASE_BASE="${VRAS_RELEASE_BASE:-https://github.com/rootseeker001/VRAS/releases}"
ROOT="${VRAS_ROOT:-}"   # only for the installer's own tests: puts every file under a scratch folder
BIN="$ROOT/usr/local/bin/vras-agent"
PLIST="$ROOT/Library/LaunchDaemons/com.vras.agent.plist"
LOG="$ROOT/var/log/vras-agent.log"
CONFIG_DIR="$ROOT/etc/vras"
LABEL="com.vras.agent"

MODE=install
VERSION=latest
SRC=""
while [ $# -gt 0 ]; do
  case "$1" in
    --update-only) MODE=update ;;
    --uninstall) MODE=uninstall ;;
    --version) [ $# -ge 2 ] || { echo "--version needs a number, e.g. 0.11.0" >&2; exit 1; }; VERSION="$2"; shift ;;
    --binary) [ $# -ge 2 ] || { echo "--binary needs a file path" >&2; exit 1; }; SRC="$2"; shift ;;
    --allow-jobs|--allow-reboot|--allow-scripts)
      echo "Update-now jobs are not available on macOS yet (they come in a later agent version)." >&2; exit 1 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
  shift
done

[ "$(uname -s)" = "Darwin" ] || { echo "This installer is for macOS. On Linux use install.sh." >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "Please run as root (sudo)." >&2; exit 1; }

stop_agent() {
  launchctl bootout "system/$LABEL" >/dev/null 2>&1 || true
}

if [ "$MODE" = uninstall ]; then
  stop_agent
  rm -f "$PLIST" "$BIN" "$LOG"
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

echo "Done. The first report is being sent now, then every hour."
echo "Log: /var/log/vras-agent.log"
