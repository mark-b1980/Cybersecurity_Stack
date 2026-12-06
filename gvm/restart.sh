#!/bin/bash
# ---------------------------------------------------------------
# restart.sh - (re)start GVM and re-apply its configuration. Idempotent, no data loss.
#
# Pulls the images pinned in version.conf, creates the data directories, starts the containers,
# waits for gvmd, sets the password of the user "admin" from .env and creates the weekly scans
# of all site networks (lib/configure_scans.sh - settings GVM_SCAN_* in .env, README "Scans").
# ---------------------------------------------------------------
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
[ -f .env ] || { echo "ERROR: no .env - run ./initial_setup.sh first"; exit 1; }
set -a; . ./version.conf; . ./.env; set +a

# one directory per persistent volume (must exist before startup); sockets stay in Docker volumes
for v in $(docker compose config --volumes); do
  case "$v" in *socket*) ;; *) mkdir -p "${DATA_ROOT_DIR:-./data}/$v" ;; esac
done

docker compose pull -q || { echo "ERROR: could not pull the GVM images (registry.community.greenbone.net reachable?)"; exit 1; }
docker compose down --remove-orphans
docker compose up -d || { echo "ERROR: docker compose up failed - docker compose logs"; exit 1; }

echo "Waiting for gvmd (first start can take up to 15 minutes) ..."
for i in $(seq 1 90); do
  docker compose exec -T -u gvmd gvmd gvmd --get-users 2>/dev/null | grep -q '^admin$' && break
  sleep 10
done
if ! docker compose exec -T -u gvmd gvmd gvmd --get-users 2>/dev/null | grep -q '^admin$'; then
  echo "ERROR: gvmd did not come up - docker compose logs gvmd"
  exit 1
fi
docker compose exec -T -u gvmd gvmd gvmd --user=admin --new-password="$PASSWORD" >/dev/null \
  && echo "Admin password applied from .env."
lib/configure_scans.sh --background
docker compose ps
echo "GVM: https://$(hostname -I | awk '{print $1}'):${GVM_WEB_PORT:-9392}/  (user admin)"
