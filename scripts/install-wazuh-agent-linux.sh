#!/usr/bin/env bash
set -euo pipefail

MANAGER="${WAZUH_MANAGER:-192.168.20.1}"
AGENT_NAME="${WAZUH_AGENT_NAME:-$(hostname)}"
AGENT_GROUP="${WAZUH_AGENT_GROUP:-linux}"
PORT="${WAZUH_AGENT_PORT:-1514}"
ENROLL_PORT="${WAZUH_ENROLL_PORT:-1515}"
ARCHIVE="${WAZUH_AGENT_DEB:-}"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run this script with sudo."
  exit 1
fi

apt-get update
apt-get install -y curl

if [[ -z "$ARCHIVE" ]]; then
  curl -fsSL "https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.9.2-1_amd64.deb" -o /tmp/wazuh-agent.deb
else
  cp "$ARCHIVE" /tmp/wazuh-agent.deb
fi

WAZUH_MANAGER="$MANAGER" WAZUH_MANAGER_PORT="$PORT" WAZUH_AGENT_NAME="$AGENT_NAME" \
WAZUH_AGENT_GROUP="$AGENT_GROUP" \
dpkg -i /tmp/wazuh-agent.deb

systemctl daemon-reload
systemctl enable wazuh-agent
systemctl restart wazuh-agent

systemctl is-active --quiet wazuh-agent
echo "wazuh_agent_installed=active"
echo "manager=$MANAGER agent_name=$AGENT_NAME group=$AGENT_GROUP"
