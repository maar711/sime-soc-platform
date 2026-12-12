#!/usr/bin/env bash
# Install the SIME endpoint agent on Linux as a systemd service.
#
#   sudo bash install-linux.sh
#
# Finds the platform on the LAN, enrolls itself for a per-agent token, and
# starts the systemd service. No server address or shared token is required.
#
# Reads auth/syslog/journald/nginx/apache/postgres logs that actually exist.
# Standard-library Python only; no pip, no virtualenv, no package feed.
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/opt/sime-agent}"
CONFIG_DIR="${CONFIG_DIR:-/etc/sime-agent}"
CONFIG_FILE="$CONFIG_DIR/agent.json"
STATE_DIR="${STATE_DIR:-/var/lib/sime-agent}"
SERVICE_NAME="sime-agent"
FORCE=0
SERVER=""
TOKEN=""
AGENT_ID=""
NO_UI=0

usage() {
    cat <<'EOF'
Usage: sudo bash install-linux.sh [options]

  --server URL     Platform base URL, e.g. http://192.168.1.10:8081.
                   Omit it to discover the platform on the local network.
                   Use "auto" to re-discover at every agent start.
  --token TOKEN    Optional legacy shared token. Omit it and the agent enrolls
                   itself with the platform and stores a per-agent token.
  --id ID          Stable agent id (default: sime-<hostname>)
  --force          Rewrite an existing config file
  --no-ui          Do not offer to open the local status page at the end
  -h, --help       Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --server)
            [[ $# -ge 2 ]] || { echo "--server needs a value" >&2; exit 2; }
            SERVER="$2"; shift 2 ;;
        --token)
            [[ $# -ge 2 ]] || { echo "--token needs a value" >&2; exit 2; }
            TOKEN="$2"; shift 2 ;;
        --id)
            [[ $# -ge 2 ]] || { echo "--id needs a value" >&2; exit 2; }
            AGENT_ID="$2"; shift 2 ;;
        --force)
            FORCE=1; shift ;;
        --no-ui)
            NO_UI=1; shift ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            echo "Unknown argument: $1" >&2; usage; exit 2 ;;
    esac
done

if [[ "$(id -u)" -ne 0 ]]; then
    echo "Run this installer with sudo." >&2
    exit 1
fi

# A token is optional: without one the agent enrolls and caches a per-agent
# credential. The env fallback keeps existing automation working.
TOKEN="${TOKEN:-${SIME_AGENT_TOKEN:-}}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_ROOT="$(dirname "$SCRIPT_DIR")"
if [[ ! -f "$AGENT_ROOT/sime_agent/__main__.py" ]]; then
    echo "Agent package not found next to the installer: $AGENT_ROOT/sime_agent" >&2
    exit 1
fi

# ── Python 3.9+ ────────────────────────────────────────────────────────────
if ! command -v python3 >/dev/null 2>&1; then
    echo "python3 not found; installing it..."
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y python3
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y python3
    elif command -v yum >/dev/null 2>&1; then
        yum install -y python3
    elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache python3
    else
        echo "Install Python 3.9+ manually and re-run." >&2
        exit 1
    fi
fi

PYTHON_BIN="$(command -v python3)"
if ! "$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)'; then
    echo "Python 3.9 or newer is required (found $("$PYTHON_BIN" -V 2>&1))." >&2
    exit 1
fi

# ── platform auto-discovery ────────────────────────────────────────────────
if [[ -z "$SERVER" ]]; then
    echo "No --server given; searching the local network for the SIME platform..."
    DISCOVERED="$(PYTHONPATH="$AGENT_ROOT" "$PYTHON_BIN" -m sime_agent discover --print-url 2>/dev/null || true)"
    if [[ -z "$DISCOVERED" ]]; then
        echo "Auto-discovery found no SIME platform on this network." >&2
        echo "Find the platform host and rerun with: --server http://<server-ip>:8081" >&2
        exit 2
    fi
    SERVER="$DISCOVERED"
    echo "Discovered platform: $SERVER"
fi

if [[ "$SERVER" != "auto" && ! "$SERVER" =~ ^https?:// ]]; then
    echo "--server must start with http:// or https://, or be 'auto'" >&2
    exit 2
fi

mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" "$STATE_DIR"
rm -rf "$INSTALL_DIR/sime_agent"
cp -R "$AGENT_ROOT/sime_agent" "$INSTALL_DIR/"
chmod -R a+rX "$INSTALL_DIR/sime_agent"
chmod 750 "$STATE_DIR"

if [[ -f "$CONFIG_FILE" && "$FORCE" -ne 1 ]]; then
    echo "Keeping existing config: $CONFIG_FILE (use --force to rewrite it)."
else
    SIME_INSTALL_SERVER="$SERVER" \
    SIME_INSTALL_TOKEN="$TOKEN" \
    SIME_INSTALL_AGENT_ID="$AGENT_ID" \
    SIME_INSTALL_STATE_DIR="$STATE_DIR" \
    "$PYTHON_BIN" - "$CONFIG_FILE" <<'PY'
import json
import os
import re
import socket
import sys

target = sys.argv[1]
server = os.environ["SIME_INSTALL_SERVER"].rstrip("/")
token = os.environ.get("SIME_INSTALL_TOKEN", "")
agent_id = os.environ.get("SIME_INSTALL_AGENT_ID", "").strip()
hostname = socket.gethostname()
if not agent_id:
    agent_id = "sime-" + re.sub(r"[^A-Za-z0-9_.-]+", "-", hostname).strip("-._").lower()
agent_id = re.sub(r"[^A-Za-z0-9_.-]+", "-", agent_id)[:64]

config = {
    "server_url": server,
    "token": token,
    "agent_id": agent_id,
    "hostname": hostname,
    "state_dir": os.environ["SIME_INSTALL_STATE_DIR"],
    "poll_interval_seconds": 5,
    "batch_size": 200,
    "heartbeat_interval_seconds": 60,
    "request_timeout_seconds": 30,
    "verify_tls": server.startswith("https://"),
    "log_level": "INFO",
    "windows": {"enabled": False},
    "journald": {"enabled": True, "units": [], "initial_lookback_minutes": 60},
}
with open(target, "w", encoding="utf-8") as handle:
    json.dump(config, handle, ensure_ascii=False, indent=2)
    handle.write("\n")
PY
    chmod 600 "$CONFIG_FILE"
    chown root:root "$CONFIG_FILE"
fi

cat > "/etc/systemd/system/$SERVICE_NAME.service" <<EOF
[Unit]
Description=SIME Endpoint Agent (SOC log shipper)
Documentation=file://$INSTALL_DIR/sime_agent/__init__.py
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR
ExecStart=$PYTHON_BIN -m sime_agent run --config $CONFIG_FILE
Restart=always
RestartSec=5
User=root
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ReadWritePaths=$STATE_DIR

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "$SERVICE_NAME" >/dev/null
systemctl restart "$SERVICE_NAME"

sleep 2
if systemctl is-active --quiet "$SERVICE_NAME"; then
    echo "SIME agent installed and active."
else
    echo "SIME agent failed to start. Inspect: journalctl -u $SERVICE_NAME -n 100 --no-pager" >&2
    exit 1
fi

echo "  Config : $CONFIG_FILE"
echo "  State  : $STATE_DIR"
echo "  Logs   : journalctl -u $SERVICE_NAME -f  (or $STATE_DIR/agent.log)"

echo ""
echo "Running a connectivity check (the agent enrolls automatically if needed)..."
if ! (cd "$INSTALL_DIR" && "$PYTHON_BIN" -m sime_agent doctor --config "$CONFIG_FILE"); then
    echo "WARNING: doctor reported a problem. The service keeps retrying; check network and enrollment." >&2
fi

echo ""
echo "Status UI (shows running/stopped and can control the service):"
echo "  cd $INSTALL_DIR && sudo $PYTHON_BIN -m sime_agent ui --config $CONFIG_FILE --allow-control"
echo "  then open http://127.0.0.1:9080/"
echo ""
echo "Status from a terminal (works over SSH):"
echo "  cd $INSTALL_DIR && $PYTHON_BIN -m sime_agent status --config $CONFIG_FILE"

if [[ "$NO_UI" -eq 0 && -t 0 ]]; then
    echo ""
    read -r -p "Open the status UI now? Ctrl+C closes it. [y/N] " answer
    if [[ "$answer" =~ ^[Yy]$ ]]; then
        cd "$INSTALL_DIR"
        exec "$PYTHON_BIN" -m sime_agent ui --config "$CONFIG_FILE" --allow-control
    fi
fi

echo ""
echo "Optional test event:"
echo "  cd $INSTALL_DIR && $PYTHON_BIN -m sime_agent test --config $CONFIG_FILE --send-test-event"
