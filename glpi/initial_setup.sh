#!/bin/bash
# ---------------------------------------------------------------
# initial_setup.sh - first installation of GLPI at a site.
#
# Usage: ./initial_setup.sh [<server address>]
#
# <server address> = IP or DNS name the agents and browsers use to reach this host
# (port 8443); it is in the TLS certificate and in every agent installer. Asked for if
# not given. Writes .env (passwords, address, time zone) and runs restart.sh.
# Refuses to run over an existing installation - use ./hard_reset.sh to start over.
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [ -f .env ] || [ -n "$(ls -A data/live/db 2>/dev/null)" ]; then
  echo "ERROR: GLPI is already installed here (.env / data/live/db exist)."
  echo "       ./restart.sh to restart or update, ./hard_reset.sh to start over (deletes all inventory data)."
  exit 1
fi

SERVER_ADDRESS="${1:-}"
if [ -z "$SERVER_ADDRESS" ]; then
  DEFAULT="$(hostname -I | awk '{print $1}')"
  read -r -p "IP or DNS name the agents use to reach this host [${DEFAULT}]: " SERVER_ADDRESS
  SERVER_ADDRESS="${SERVER_ADDRESS:-$DEFAULT}"
fi
NETS="$(ip -4 -o addr show scope global | awk '$2 !~ /^(docker|br-|veth)/ {print $4}' | paste -sd' ')"
DNS="$(sed -n 's/^DNS_SERVERS=\([^#]*\).*/\1/p' ../elk/detection_rules/custom_vars.conf 2>/dev/null | xargs)"
echo "Network discovery scans the site's networks daily (ping, ARP, SNMP) and adds the devices to GLPI."
echo "Default (Enter): the /24 of every pfSense IP in DNS_SERVERS (ELK custom_vars.conf: ${DNS:-not set})"
echo "plus this host's networks (${NETS:-?}), without GUEST_NETWORKS."
echo "Or enter the networks (CIDR or first-last, space-separated), 'off' = no discovery."
read -r -p "Networks to discover [Enter = default]: " ND_RANGES
TZ_HOST="$(timedatectl show -p Timezone --value 2>/dev/null || true)"
[ -n "$TZ_HOST" ] && [ "$TZ_HOST" != UTC ] || TZ_HOST=Europe/Vienna

pw() { tr -dc A-Za-z0-9 </dev/urandom | head -c 24; }
umask 077
cat > .env <<ENV
# GLPI site values (git-ignored) - keep a copy in the password manager
SERVER_ADDRESS=${SERVER_ADDRESS}
TIMEZONE=${TZ_HOST}
# GLPI super-admin "glpi" (web UI) - restart.sh sets this password
ADMIN_PASSWORD=$(pw)
# Agents authenticate with these credentials (embedded in the agent installers)
INVENTORY_USER=inventory
INVENTORY_PASSWORD=$(pw)
DB_PASSWORD=$(pw)
DB_ROOT_PASSWORD=$(pw)
# Network discovery (README 5.5): CIDR or first-last, space-separated; off = disabled;
# empty = the /24 of every DNS_SERVERS IP (ELK custom_vars.conf) + this host's networks, without GUEST_NETWORKS
NETDISCOVERY_RANGES="${ND_RANGES}"
# SNMP credentials of the switches / printers / APs (glpi-netdiscovery --credentials, space-separated),
# e.g. "version:2c,community:<site community>" or "version:3,username:glpi,authprotocol:sha,authpassword:<pw>"
NETDISCOVERY_SNMP="version:2c,community:public version:1,community:public"
NETDISCOVERY_HOUR=2
ENV

./restart.sh

echo "--------------------------------------------------------"
echo "GLPI: https://${SERVER_ADDRESS}:8443/"
echo "User: glpi   Password: $(grep ^ADMIN_PASSWORD= .env | cut -d= -f2-)"
echo "--------------------------------------------------------"
echo "Next: cron for backup_db.sh, file backup, agent installers (README 0)."
