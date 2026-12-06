#!/bin/bash
# ---------------------------------------------------------------
# initial_setup.sh - create ./.env with new passwords and start ELK.
#
# Usage: ./initial_setup.sh   -> first installation on an empty folder
#                                (no .env, no ./data - aborts otherwise)
# Start over from scratch (deletes ALL data incl. snapshots and .env, then runs
# this script):  ./hard_reset.sh
#
# Run as the uid 1000 user (not root). Login afterwards:
#   http://<ELASTIC_IP>:5601   user: elastic   password: see output / .env
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

set -a; . ./version.conf; set +a     # STACK_VERSION (pinned in git, lib/update_version.sh)

if [[ -f .env ]]; then
  echo "ERROR: .env already exists - ELK is set up. Use ./restart.sh to start it,"
  echo "       or ./hard_reset.sh to delete everything and install from scratch."
  exit 1
fi
if [[ -d data && -n "$(ls -A data 2>/dev/null)" ]]; then
  echo "ERROR: ./data is not empty (old certificates / databases would not match the new"
  echo "       passwords). Use ./hard_reset.sh to delete everything and install from scratch."
  exit 1
fi

# Elasticsearch needs vm.max_map_count >= 262144 on the host
if (( $(cat /proc/sys/vm/max_map_count) < 262144 )); then
  echo "Setting vm.max_map_count=262144 (needs sudo, persisted in /etc/sysctl.d/)"
  echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-elasticsearch.conf >/dev/null
  sudo /usr/sbin/sysctl -q -p /etc/sysctl.d/99-elasticsearch.conf
fi

# Optional threat intel API keys (free accounts, one key per SOC is enough - README 7.2).
# Press Enter to skip; add them later to .env and run ./restart.sh
ABUSECH_AUTH_KEY="${ABUSECH_AUTH_KEY:-}"; OTX_API_KEY="${OTX_API_KEY:-}"
if [[ -t 0 ]]; then
  echo "Threat intelligence feeds (optional, Enter = skip):"
  [[ -n "$ABUSECH_AUTH_KEY" ]] || read -r -p "  abuse.ch Auth-Key (https://auth.abuse.ch): " ABUSECH_AUTH_KEY
  [[ -n "$OTX_API_KEY" ]]      || read -r -p "  AlienVault OTX API key (https://otx.alienvault.com -> Settings): " OTX_API_KEY
fi

# How long logs and metrics are kept (elk/.env LOG_RETENTION_DAYS, change later + ./restart.sh)
LOG_RETENTION_DAYS="${LOG_RETENTION_DAYS:-}"
if [[ -t 0 && -z "$LOG_RETENTION_DAYS" ]]; then
  echo "Log retention: logs and metrics are deleted automatically after this many days."
  echo "  More days = more disk (README 1). The privacy notice must state the same period."
  read -r -p "  Retention in days [90]: " LOG_RETENTION_DAYS
fi
LOG_RETENTION_DAYS="${LOG_RETENTION_DAYS:-90}"
[[ "$LOG_RETENTION_DAYS" =~ ^[1-9][0-9]*$ ]] || { echo "ERROR: retention must be a number of days"; exit 1; }

# Site settings for detection rules AND hunt scripts: one git-ignored file
# detection_rules/custom_vars.conf (template custom_vars.conf.sample). Existing values are
# kept on reinstalls - the questions show them as default (Enter = keep).
RULE_CONF="$SCRIPT_DIR/detection_rules/custom_vars.conf"
[[ -f "$RULE_CONF" ]] || cp "$SCRIPT_DIR/detection_rules/custom_vars.conf.sample" "$RULE_CONF"
# settings added to the template later: append the missing keys (value from the template)
while IFS= read -r line; do
  key="${line%%=*}"
  grep -q "^${key}=" "$RULE_CONF" || echo "$line" >> "$RULE_CONF"
done < <(grep -E '^[A-Z_]+=' "$SCRIPT_DIR/detection_rules/custom_vars.conf.sample")
# one-time migration of the former second file ../scripts/custom_vars.conf
OLD_HUNT_CONF="$SCRIPT_DIR/../scripts/custom_vars.conf"
if [[ -f "$OLD_HUNT_CONF" ]]; then
  for key in GUEST_NETWORKS ADMIN_SOURCES; do
    val="$(grep -s "^${key}=" "$OLD_HUNT_CONF" | cut -d= -f2-)"
    [[ -n "$val" ]] && sed -i "s|^${key}=.*|${key}=${val}|" "$RULE_CONF"
  done
  rm -f "$OLD_HUNT_CONF"
  echo "Moved GUEST_NETWORKS / ADMIN_SOURCES from scripts/custom_vars.conf to detection_rules/custom_vars.conf"
fi
if [[ -t 0 ]]; then
  ask_ips() {  # ask_ips <KEY> <question> <default>
    local cur ans
    cur="$(grep -s "^$1=" "$RULE_CONF" | cut -d= -f2- | sed 's/#.*//; s/ *$//')"
    read -r -p "  $2 [${cur:-$3}]: " ans
    ans="${ans:-${cur:-$3}}"
    for x in $ans; do
      python3 -c "import ipaddress,sys; ipaddress.ip_network(sys.argv[1], strict=False)" "$x" 2>/dev/null \
        || { echo "  WARNING: '$x' is not a valid IP - ignored"; ans="${ans//$x/}"; }
    done
    local comment; comment="$(grep -s "^$1=" "$RULE_CONF" | grep -o '#.*' || true)"   # keep a trailing comment
    sed -i "s|^$1=.*|$1=$(echo $ans)${comment:+   $comment}|" "$RULE_CONF"
  }
  GW="$(ip route show default | awk '{print $3; exit}')"
  echo "Site settings (detection_rules/custom_vars.conf - Enter keeps the value in brackets):"
  echo "  DNS servers clients may use: the pfSense IP in EVERY network / VLAN + AD domain controllers."
  echo "  All other DNS servers raise the alert 'DNS bypassing the pfSense resolver'."
  ask_ips DNS_SERVERS "DNS servers (space-separated)" "$GW"
  echo "  Hosts allowed to scan / reach odd ports (pentest workstation). This host is added automatically."
  ask_ips EXCLUDED_HOSTS "Allowed scanners (space-separated, Enter = none)" ""
  echo "  Guest / visitor networks (CIDR, e.g. 192.168.50.0/24) - ignored by the device and admin-connection hunts."
  echo "  The Wi-Fi name (SSID) is not in the logs - use the subnet of the guest Wi-Fi."
  ask_ips GUEST_NETWORKS "Guest networks (space-separated, Enter = none)" ""
  # Home countries: VPN logins from any other country raise a high alert (no default - must be entered)
  cur="$(grep -s '^HOME_COUNTRIES=' "$RULE_CONF" | cut -d= -f2- | sed 's/#.*//' | xargs)"
  echo "  Country code(s) of this site (ISO, e.g. AT, DE, CH, CZ - several: AT DE)."
  echo "  Every VPN login from another country raises a high alert."
  while true; do
    read -r -p "  Home countries${cur:+ [$cur]}: " ans
    ans="$(echo "${ans:-$cur}" | tr '[:lower:],' '[:upper:] ' | xargs)"
    [[ "$ans" =~ ^[A-Z]{2}( [A-Z]{2})*$ ]] && break
    echo "  Use two-letter country codes separated by spaces, e.g. AT or AT DE."
  done
  grep -q '^HOME_COUNTRIES=' "$RULE_CONF" || echo "HOME_COUNTRIES=" >> "$RULE_CONF"
  sed -i "s|^HOME_COUNTRIES=.*|HOME_COUNTRIES=${ans}|" "$RULE_CONF"
fi

pw() { head -c 512 /dev/urandom | tr -dc A-Za-z0-9 | head -c "$1"; }
ELASTIC_PASSWORD="$(pw 24)"
ELASTIC_IP="$(hostname -I | awk '{print $1}')"

cat > .env <<EOF
CLUSTER_NAME=soc-$(hostname -s)
LICENSE=basic
ELASTIC_IP=${ELASTIC_IP}
ES_PORT=9200
KIBANA_PORT=5601
ES_MEM_LIMIT=4g
KB_MEM_LIMIT=2g
# user "elastic" - also used for Kibana login and by Fleet Server
ELASTIC_PASSWORD=${ELASTIC_PASSWORD}
# must be identical to ELASTIC_PASSWORD (Fleet Server logs in to Kibana as "elastic")
KIBANA_PASSWORD=${ELASTIC_PASSWORD}
# Kibana encryption key - keep it, otherwise saved secrets can't be decrypted after a restore
ENCRYPTION_KEY=$(pw 48)
# Days until logs and metrics are deleted (ILM policy soc-retention) - README 1.1; ./restart.sh applies changes
LOG_RETENTION_DAYS=${LOG_RETENTION_DAYS}
# Threat intel feeds (empty = disabled) - README 7.2
ABUSECH_AUTH_KEY=${ABUSECH_AUTH_KEY}
OTX_API_KEY=${OTX_API_KEY}
EOF
chmod 600 .env

# Check that all images exist before starting
if ! docker compose pull --quiet; then
  echo "ERROR: could not pull the images for STACK_VERSION=${STACK_VERSION} (version.conf) - check the"
  echo "       network / registry, then run ./initial_setup.sh again"
  rm -f .env
  exit 1
fi

# restart.sh: creates the ./data layout, starts the stack, then kibana_setup.sh
# (integrations, agent policies, data views) and detection_rules.sh
bash restart.sh

if ! docker compose ps --status running --services | grep -qx es01; then
  echo "ERROR: Elasticsearch is not running - check 'docker compose logs es01'"
  exit 1
fi

echo "--------------------------------------------------------"
echo "Kibana:   http://${ELASTIC_IP}:5601   (first start takes a few minutes)"
echo "User:     elastic"
echo "Password: ${ELASTIC_PASSWORD}"
echo "--------------------------------------------------------"
echo "Store the password and elk/.env in the password manager."
