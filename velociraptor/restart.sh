#!/bin/bash
# ---------------------------------------------------------------
# restart.sh - (re)build and (re)start the Velociraptor server. Idempotent, no data loss.
#
#  1. reads the pinned release (version.conf) and the site values (.env)
#  2. creates / migrates the data layout (data/config, data/live, data/enrollment)
#  3. builds the image (official binary, SHA-256 checked)
#  4. first run: generates the server config with new keys (CA, server cert);
#     every run: re-applies the stack settings (paths, binds, server address) to it
#  5. sets the admin password from .env, starts the server, waits until healthy
#  6. writes the client installers to data/enrollment/ (client_installers.sh)
#
# Run as the user with uid 1000 (owns data/). Data layout and backup: README 1 + 3.
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/../versions.conf"   # BUSYBOX_IMAGE (pinned helper image)
cd "$SCRIPT_DIR"

if [ "$(id -u)" -ne 1000 ]; then
  echo "WARNING: run this script as the user with uid 1000 (data directories must be owned by uid 1000)"
fi
[ -f .env ] || { echo "ERROR: no .env - run ./initial_setup.sh first"; exit 1; }

env_get() { { grep -s "^$1=" .env || true; } | tail -n1 | cut -d= -f2-; }
ADMIN_USER="$(env_get ADMIN_USER)";         ADMIN_USER="${ADMIN_USER:-admin}"
ADMIN_PASSWORD="$(env_get ADMIN_PASSWORD)"; ADMIN_PASSWORD="${ADMIN_PASSWORD:-$(env_get PASSWORD)}"   # old .env: PASSWORD
SERVER_ADDRESS="$(env_get SERVER_ADDRESS)"; SERVER_ADDRESS="${SERVER_ADDRESS:-$(env_get SERVER_IP)}"  # old .env: SERVER_IP
[ -n "$ADMIN_PASSWORD" ] && [ -n "$SERVER_ADDRESS" ] || { echo "ERROR: ADMIN_PASSWORD / SERVER_ADDRESS missing in .env"; exit 1; }

# Pinned release -> environment for docker compose (build args, image tag)
set -a; . ./version.conf; set +a

# --- data layout --------------------------------------------------------------
#   data/config/      server.config.yaml (CA + server keys) + client.config.yaml -> BACK UP (secret)
#   data/live/        datastore (clients, collections, hunts) + server logs     -> EXCLUDE from file backups
#   data/enrollment/  client installers (re-created on every run)
#   data/cache/       downloaded Windows MSI + build log (re-created if missing)
docker compose down 2>/dev/null || true

# One-time migration from the old wlambert/velociraptor layout (config + datastore directly in data/)
if [ -f data/server.config.yaml ] && [ ! -e data/config ]; then
  echo "Migrating old layout: data/server.config.yaml -> data/config/, rest of data/ -> data/live/datastore/"
  docker run --rm -v "$(realpath ./data)":/d "$BUSYBOX_IMAGE" sh -c '
    mkdir -p /d/config /d/live/datastore /d/live/logs &&
    mv /d/server.config.yaml /d/config/ &&
    for f in /d/* /d/.[!.]*; do
      case "$f" in /d/config|/d/live|"/d/.[!.]*") ;; *) mv "$f" /d/live/datastore/ ;; esac
    done &&
    chown -R 1000:1000 /d'
  rm -f data/config/client.config.yaml
fi

mkdir -p data/config data/live/datastore data/live/logs data/enrollment data/cache
chmod 700 data/config

# --- image -------------------------------------------------------------------
docker compose build --quiet
vr() {  # vr <args...> -> velociraptor CLI in a one-off container (same image, user and mounts)
  docker compose run --rm --no-deps -T velociraptor "$@"
}

# --- server config -----------------------------------------------------------
# Stack settings, re-applied on every run (RFC 7396 merge; keys stay untouched)
LAYOUT="$(cat <<EOF
{
  "Client":    {"server_urls": ["https://${SERVER_ADDRESS}:8000/"]},
  "Frontend":  {"hostname": "${SERVER_ADDRESS}", "bind_address": "0.0.0.0", "bind_port": 8000},
  "GUI":       {"bind_address": "0.0.0.0", "bind_port": 8889,
                "public_url": "https://${SERVER_ADDRESS}:8889/app/index.html"},
  "Datastore": {"location": "/velociraptor/datastore", "filestore_directory": "/velociraptor/datastore"},
  "Logging":   {"output_directory": "/velociraptor/logs", "separate_logs_per_component": true}
}
EOF
)"

CFG=data/config/server.config.yaml
if [ ! -s "$CFG" ]; then
  echo "Generating a new server config (new CA and keys) for https://${SERVER_ADDRESS}:8000/ ..."
  vr config generate --merge "$LAYOUT" > "$CFG.new"
else
  OLD_URL="$(grep -A1 '^  server_urls:' "$CFG" | tail -n1 | sed 's/^ *- *//')"
  if [ "$OLD_URL" != "https://${SERVER_ADDRESS}:8000/" ]; then
    echo "WARNING: server address changes from ${OLD_URL} to https://${SERVER_ADDRESS}:8000/"
    echo "         Installed clients keep the old address - deploy the new installers to all of them (README 5)."
  fi
  vr --config /velociraptor/config/server.config.yaml config show --merge "$LAYOUT" > "$CFG.new"
fi
grep -q '^Client:' "$CFG.new" || { echo "ERROR: config generation failed:"; cat "$CFG.new"; rm -f "$CFG.new"; exit 1; }
mv "$CFG.new" "$CFG"; chmod 600 "$CFG"

vr --config /velociraptor/config/server.config.yaml config client > data/config/client.config.yaml.new
mv data/config/client.config.yaml.new data/config/client.config.yaml; chmod 600 data/config/client.config.yaml

# Admin user: password from .env (also resets a password changed in the GUI)
vr --config /velociraptor/config/server.config.yaml user add --role administrator \
  "$ADMIN_USER" "$ADMIN_PASSWORD" >/dev/null

# --- start -------------------------------------------------------------------
docker compose up -d
echo "Waiting for Velociraptor to become healthy ..."
for _ in $(seq 1 30); do
  [ "$(docker inspect -f '{{.State.Health.Status}}' velociraptor 2>/dev/null)" = healthy ] && break
  sleep 5
done
docker compose ps
if [ "$(docker inspect -f '{{.State.Health.Status}}' velociraptor 2>/dev/null)" != healthy ]; then
  echo "ERROR: Velociraptor is not healthy - docker compose logs velociraptor --tail 50"
  exit 1
fi

lib/client_installers.sh
../enrollment/build_bundle.sh --quiet || echo "WARNING: enrollment bundle not rebuilt - run ../enrollment/build_bundle.sh"
echo
echo "Velociraptor ${VELOCIRAPTOR_VERSION}: GUI https://${SERVER_ADDRESS}:8889/  (user ${ADMIN_USER}, password: grep ADMIN_PASSWORD .env)"
