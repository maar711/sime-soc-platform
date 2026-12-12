#!/usr/bin/env bash
set -euo pipefail

DESTINATION="${SOC_SYSLOG_DESTINATION:-192.168.20.1}"
DESTINATION_PORT="${SOC_SYSLOG_PORT:-514}"
CONF="/etc/rsyslog.d/60-soc-platform.conf"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Run with sudo."
  exit 1
fi

cat > "$CONF" <<EOF
*.* @@${DESTINATION}:${DESTINATION_PORT}
EOF

systemctl restart rsyslog
systemctl is-active --quiet rsyslog
logger -t soc-platform "Linux syslog transport configured for ${DESTINATION}:${DESTINATION_PORT}"
echo "linux_syslog_configured=active destination=${DESTINATION}:${DESTINATION_PORT}"
