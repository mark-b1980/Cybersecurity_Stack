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

STACK_VERSION="9.5.7"   # check that ALL images exist: docker manifest inspect docker.elastic.co/beats/filebeat:<version>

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
# Press Enter to skip; add them later to .env and run ./kibana_setup.sh && ./detection_rules.sh
ABUSECH_AUTH_KEY="${ABUSECH_AUTH_KEY:-}"; OTX_API_KEY="${OTX_API_KEY:-}"
if [[ -t 0 ]]; then
  echo "Threat intelligence feeds (optional, Enter = skip):"
  [[ -n "$ABUSECH_AUTH_KEY" ]] || read -r -p "  abuse.ch Auth-Key (https://auth.abuse.ch): " ABUSECH_AUTH_KEY
  [[ -n "$OTX_API_KEY" ]]      || read -r -p "  AlienVault OTX API key (https://otx.alienvault.com -> Settings): " OTX_API_KEY
fi

# Settings for the hunt scripts in ../scripts (git-ignored ../scripts/custom_vars.conf).
# Guest networks are ignored by the new-devices hunt (phones with random MACs = noise).
HUNT_CONF="$SCRIPT_DIR/../scripts/custom_vars.conf"
mkdir -p "$SCRIPT_DIR/../scripts"
[[ -f "$HUNT_CONF" ]] || cat > "$HUNT_CONF" <<'EOF'
# Site-specific settings for the hunt scripts in this folder (created by elk/initial_setup.sh,
# git-ignored). Values: space-separated.

# Guest / visitor networks (CIDR) - ignored by hunt-new-devices.py and hunt-new-admin-conn.py
GUEST_NETWORKS=

# Hosts that legitimately administer others (admin PC, RMM / backup / management server) -
# ignored as source by hunt-new-admin-conn.py. IPs, space-separated.
ADMIN_SOURCES=
EOF
if [[ -t 0 ]]; then
  current="$(grep -s '^GUEST_NETWORKS=' "$HUNT_CONF" | cut -d= -f2-)"
  echo "Guest / visitor networks to ignore in the new-devices hunt."
  echo "  Network address with prefix, several separated by spaces (e.g. 192.168.50.0/24)."
  echo "  The Wi-Fi name (SSID) is not visible in the logs - use the subnet of the guest Wi-Fi."
  read -r -p "  Guest networks [${current:-none}]: " answer
  answer="${answer:-$current}"
  for net in $answer; do
    python3 -c "import ipaddress,sys; ipaddress.ip_network(sys.argv[1], strict=False)" "$net" 2>/dev/null \
      || { echo "  WARNING: '$net' is not a valid network - ignored"; answer="${answer//$net/}"; }
  done
  sed -i "s|^GUEST_NETWORKS=.*|GUEST_NETWORKS=$(echo $answer)|" "$HUNT_CONF"
fi

# Site-specific values for the own detection rules (git-ignored detection_rules/custom_vars.conf,
# created from the template custom_vars.conf.sample). Asked once - keep it on reinstalls.
RULE_CONF="$SCRIPT_DIR/detection_rules/custom_vars.conf"
[[ -f "$RULE_CONF" ]] || cp "$SCRIPT_DIR/detection_rules/custom_vars.conf.sample" "$RULE_CONF"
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
    sed -i "s|^$1=.*|$1=$(echo $ans)|" "$RULE_CONF"
  }
  GW="$(ip route show default | awk '{print $3; exit}')"
  echo "Detection rule settings (detection_rules/custom_vars.conf):"
  echo "  DNS servers clients may use: the pfSense IP in EVERY network / VLAN + AD domain controllers."
  echo "  All other DNS servers raise the alert 'DNS bypassing the pfSense resolver'."
  ask_ips DNS_SERVERS "DNS servers (space-separated)" "$GW"
  echo "  Hosts allowed to scan / reach odd ports (pentest workstation). This host is added automatically."
  ask_ips EXCLUDED_HOSTS "Allowed scanners (space-separated, Enter = none)" ""
fi

pw() { head -c 512 /dev/urandom | tr -dc A-Za-z0-9 | head -c "$1"; }
ELASTIC_PASSWORD="$(pw 24)"
ELASTIC_IP="$(hostname -I | awk '{print $1}')"

cat > .env <<EOF
STACK_VERSION=${STACK_VERSION}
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
# Threat intel feeds (empty = disabled) - README 7.2
ABUSECH_AUTH_KEY=${ABUSECH_AUTH_KEY}
OTX_API_KEY=${OTX_API_KEY}
EOF
chmod 600 .env

# Check that all images exist before starting
if ! docker compose pull --quiet; then
  echo "ERROR: could not pull the images for STACK_VERSION=${STACK_VERSION} - fix STACK_VERSION"
  echo "       in this script, delete .env and run ./initial_setup.sh again"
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
