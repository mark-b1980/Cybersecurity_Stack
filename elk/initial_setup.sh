#!/bin/bash
# ---------------------------------------------------------------
# initial_setup.sh - create ./.env with new passwords and start ELK.
#
# Usage: ./initial_setup.sh          -> first installation (aborts if .env exists)
#        ./initial_setup.sh --new    -> start over: new passwords, new CA,
#                                       ALL data except ./data/backup is deleted
#
# Run as the uid 1000 user (not root). Login afterwards:
#   http://<ELASTIC_IP>:5601   user: elastic   password: see output / .env
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

STACK_VERSION="9.5.7"   # check that ALL images exist: docker manifest inspect docker.elastic.co/beats/filebeat:<version>

if [[ -f .env && "${1:-}" != "--new" ]]; then
  echo "ERROR: .env already exists - ELK is set up. Use ./restart.sh to start it,"
  echo "       or ./initial_setup.sh --new to start over with new passwords (deletes all data)."
  exit 1
fi
if [[ "${1:-}" == "--new" ]]; then
  echo "This DELETES all ELK data (except ./data/backup) and creates new passwords and certificates."
  echo "Enrolled agents must be re-enrolled afterwards (new CA)."
  read -r -p "Type YES to continue: " answer
  [[ "$answer" == "YES" ]] || { echo "Aborted."; exit 1; }
  [[ -f .env ]] && cp .env ".env.bak-$(date +%Y%m%d-%H%M%S)"
fi

# Elasticsearch needs vm.max_map_count >= 262144 on the host
if (( $(cat /proc/sys/vm/max_map_count) < 262144 )); then
  echo "Setting vm.max_map_count=262144 (needs sudo, persisted in /etc/sysctl.d/)"
  echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-elasticsearch.conf >/dev/null
  sudo /usr/sbin/sysctl -q -p /etc/sysctl.d/99-elasticsearch.conf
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
KB_MEM_LIMIT=1g
# user "elastic" - also used for Kibana login and by Fleet Server
ELASTIC_PASSWORD=${ELASTIC_PASSWORD}
# must be identical to ELASTIC_PASSWORD (Fleet Server logs in to Kibana as "elastic")
KIBANA_PASSWORD=${ELASTIC_PASSWORD}
# Kibana encryption key - keep it, otherwise saved secrets can't be decrypted after a restore
ENCRYPTION_KEY=$(pw 48)
EOF
chmod 600 .env

# Check that all images exist before deleting anything
if ! docker compose pull --quiet; then
  echo "ERROR: could not pull the images for STACK_VERSION=${STACK_VERSION} - fix the version in .env and run ./restart.sh"
  exit 1
fi

# hard_reset.sh: deletes ./data except ./data/backup and starts the stack via restart.sh
bash hard_reset.sh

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
