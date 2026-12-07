#!/usr/bin/env bash
# VRAS Linux agent installer.
#
#   sudo VRAS_SERVER=https://your-app.onrender.com/api/v1 \
#        VRAS_ORG_TOKEN=vras_org_xxxxxxxx \
#        ./install.sh [--allow-jobs [--allow-reboot] [--allow-scripts]] [--scan-path FOLDER ...] [path/to/vras-agent]
#
# What it does: installs the binary, registers this machine, and schedules an
# hourly inventory run with a systemd timer (random 0-5 min delay so a fleet
# doesn't hit the server at the same second).
#
# --allow-jobs additionally opts this machine in to "update now" from the VRAS
# dashboard: it pins the server's signing key and starts a 5-minute timer that
# asks for jobs an administrator has approved. Off by default. You can switch it
# on or off later with:  sudo vras-agent allow-jobs [--revoke]
#
# --allow-reboot (with --allow-jobs) also lets an administrator ask for a restart
# after an update, but only when the update says one is needed. The restart is
# scheduled 10 minutes ahead and 'shutdown -c' cancels it. Off by default.
#
# --allow-scripts (with --allow-jobs) also lets an administrator run a SAVED SCRIPT here, one that a second admin
# approved and that is approved again as a job. A script can do anything root can, so this is a separate switch. Off by
# default; run allow-jobs again without it to turn it off.
#
# --scan-path FOLDER (repeatable) lets VRAS read the dependency files of one of your own projects in that folder
# (requirements.txt, package-lock.json, go.sum, pom.xml and a few more) so the Packages page can check them. Off unless
# you name a folder; add or remove folders later with:  sudo vras-agent scan-paths add|remove|list|clear [FOLDER]
set -euo pipefail

: "${VRAS_SERVER:?Set VRAS_SERVER to the API base URL, e.g. https://host/api/v1}"
: "${VRAS_ORG_TOKEN:?Set VRAS_ORG_TOKEN to the one-time token from the dashboard}"
[ "$(id -u)" -eq 0 ] || { echo "Please run as root (sudo)." >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required." >&2; exit 1; }

ALLOW_JOBS=0
ALLOW_REBOOT=0
ALLOW_SCRIPTS=0
SCAN_PATHS=()
ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --allow-jobs) ALLOW_JOBS=1 ;;
    --allow-reboot) ALLOW_REBOOT=1 ;;
    --allow-scripts) ALLOW_SCRIPTS=1 ;;
    --scan-path) [ $# -ge 2 ] || { echo "--scan-path needs a folder" >&2; exit 1; }; SCAN_PATHS+=("$2"); shift ;;
    -*) echo "Unknown option: $1" >&2; exit 1 ;;
    *) ARGS+=("$1") ;;
  esac
  shift
done

SRC="${ARGS[0]:-./vras-agent}"
[ -f "$SRC" ] || { echo "Agent binary not found at $SRC" >&2; exit 1; }
BIN=/usr/local/bin/vras-agent

install -m 0755 "$SRC" "$BIN"

# The org token is passed via the environment, not the command line,
# so it never shows up in `ps` for other users.
VRAS_ORG_TOKEN="$VRAS_ORG_TOKEN" "$BIN" register --server "$VRAS_SERVER"

# Project folders are chosen before the first report so it already includes them.
for folder in ${SCAN_PATHS[@]+"${SCAN_PATHS[@]}"}; do
  "$BIN" scan-paths add "$folder" || echo "Could not add $folder; fix the message above, then run: sudo vras-agent scan-paths add $folder" >&2
done

cat > /etc/systemd/system/vras-agent.service <<'EOF'
[Unit]
Description=VRAS inventory collection
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/vras-agent run
NoNewPrivileges=true
PrivateTmp=true
EOF

cat > /etc/systemd/system/vras-agent.timer <<'EOF'
[Unit]
Description=Run VRAS inventory collection hourly

[Timer]
OnCalendar=hourly
RandomizedDelaySec=300
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now vras-agent.timer
systemctl start vras-agent.service || echo "First run failed; check: journalctl -u vras-agent" >&2

if [ "$ALLOW_REBOOT" -eq 1 ] && [ "$ALLOW_JOBS" -ne 1 ]; then
  echo "--allow-reboot only works together with --allow-jobs." >&2; exit 1
fi
if [ "$ALLOW_SCRIPTS" -eq 1 ] && [ "$ALLOW_JOBS" -ne 1 ]; then
  echo "--allow-scripts only works together with --allow-jobs." >&2; exit 1
fi
if [ "$ALLOW_JOBS" -eq 1 ]; then
  EXTRA=()
  [ "$ALLOW_REBOOT" -eq 1 ] && EXTRA+=(--allow-reboot)
  [ "$ALLOW_SCRIPTS" -eq 1 ] && EXTRA+=(--allow-scripts)
  "$BIN" allow-jobs ${EXTRA[@]+"${EXTRA[@]}"} || echo "Could not switch on update-now jobs; run 'sudo vras-agent allow-jobs' to retry." >&2
fi

echo "Done. Next scheduled run: $(systemctl list-timers vras-agent.timer --no-legend | awk '{print $1, $2}')"
echo "Logs: journalctl -u vras-agent"
