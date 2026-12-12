#!/usr/bin/env bash
# Remove the SIME endpoint agent from Linux. Config/state are kept unless --purge.
set -euo pipefail

SERVICE_NAME="sime-agent"
INSTALL_DIR="${INSTALL_DIR:-/opt/sime-agent}"
CONFIG_DIR="${CONFIG_DIR:-/etc/sime-agent}"
STATE_DIR="${STATE_DIR:-/var/lib/sime-agent}"
PURGE=0
ASSUME_YES=0

for arg in "$@"; do
    case "$arg" in
        --purge) PURGE=1 ;;
        -y|--yes) ASSUME_YES=1 ;;
        -h|--help)
            echo "Usage: sudo bash uninstall-linux.sh [--purge] [--yes]"
            exit 0 ;;
        *)
            echo "Unknown argument: $arg" >&2
            exit 2 ;;
    esac
done

if [[ "$(id -u)" -ne 0 ]]; then
    echo "Run this uninstaller with sudo." >&2
    exit 1
fi

if [[ "$ASSUME_YES" -ne 1 && -t 0 ]]; then
    read -r -p "Stop and remove the SIME agent from this machine? [y/N] " answer
    if [[ ! "$answer" =~ ^[Yy]$ ]]; then
        echo "Cancelled. The agent is still running."
        exit 0
    fi
fi

echo "Stopping the agent service..."
systemctl disable --now "$SERVICE_NAME" 2>/dev/null || true
if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
    echo "WARNING: the service still reports active. Check: systemctl status $SERVICE_NAME" >&2
else
    echo "Agent service is stopped."
fi
rm -f "/etc/systemd/system/$SERVICE_NAME.service"
systemctl daemon-reload
rm -rf "$INSTALL_DIR"

if [[ "$PURGE" -eq 1 ]]; then
    rm -rf "$CONFIG_DIR" "$STATE_DIR"
    echo "SIME agent removed, including config and checkpoints."
else
    echo "SIME agent removed. Kept config ($CONFIG_DIR) and checkpoints ($STATE_DIR)."
    echo "Use --purge to delete them too."
fi
