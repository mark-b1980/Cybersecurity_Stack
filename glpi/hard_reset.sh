#!/bin/bash
# ---------------------------------------------------------------
# hard_reset.sh - delete the GLPI installation and install it again.
#
# Deletes ALL GLPI data: database, documents, configuration and encryption key,
# certificates (new CA), database dumps in data/backup/, agent installers and .env.
# Installed agents must be reinstalled with the new installers (new CA and password).
# Usage: ./hard_reset.sh [<server address>]   (passed on to initial_setup.sh)
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/../versions.conf"   # BUSYBOX_IMAGE (pinned helper image)
cd "$SCRIPT_DIR"

echo "This deletes all GLPI data (inventory, tickets, documents, database dumps). All agents must be reinstalled."
read -r -p "Type DELETE to continue: " CONFIRM
[ "$CONFIRM" = DELETE ] || { echo "Aborted."; exit 1; }

if [ -f .env ]; then
  set -a; . ./version.conf; . ./.env; set +a
  docker compose down --remove-orphans || true
fi
# data/ contains files of uid 33 (GLPI) and 1000 (MariaDB) -> delete via a container
[ -d data ] && docker run --rm -v "$SCRIPT_DIR":/v "$BUSYBOX_IMAGE" rm -rf /v/data
rm -f .env

./initial_setup.sh "$@"
