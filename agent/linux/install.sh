#!/usr/bin/env bash
# VRAS Linux agent installer.
#
#   sudo VRAS_SERVER=https://your-app.onrender.com/api/v1 \
#        VRAS_ORG_TOKEN=vras_org_xxxxxxxx \
#        ./install.sh [path/to/vras-agent]
#
# What it does: installs the binary, registers this machine, and schedules an
# hourly inventory run with a systemd timer (random 0-5 min delay so a fleet
# doesn't hit the server at the same second).
set -euo pipefail

: "${VRAS_SERVER:?Set VRAS_SERVER to the API base URL, e.g. https://host/api/v1}"
: "${VRAS_ORG_TOKEN:?Set VRAS_ORG_TOKEN to the one-time token from the dashboard}"
[ "$(id -u)" -eq 0 ] || { echo "Please run as root (sudo)." >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required." >&2; exit 1; }

SRC="${1:-./vras-agent}"
[ -f "$SRC" ] || { echo "Agent binary not found at $SRC" >&2; exit 1; }
BIN=/usr/local/bin/vras-agent

install -m 0755 "$SRC" "$BIN"

# The org token is passed via the environment, not the command line,
# so it never shows up in `ps` for other users.
VRAS_ORG_TOKEN="$VRAS_ORG_TOKEN" "$BIN" register --server "$VRAS_SERVER"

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

echo "Done. Next scheduled run: $(systemctl list-timers vras-agent.timer --no-legend | awk '{print $1, $2}')"
echo "Logs: journalctl -u vras-agent"
