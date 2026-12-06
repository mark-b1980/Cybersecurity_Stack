#!/bin/bash
# ---------------------------------------------------------------
# hard_reset.sh - delete the Velociraptor installation and install it again.
#
# Deletes ALL Velociraptor data: keys (data/config), datastore with all collections
# and hunts (data/live), installers and .env. The new installation has a new CA -
# every installed client must be reinstalled with the new installers.
# Usage: ./hard_reset.sh [<server address>]   (passed on to initial_setup.sh)
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/../versions.conf"   # BUSYBOX_IMAGE (pinned helper image)
cd "$SCRIPT_DIR"

echo "This deletes all Velociraptor keys, collections and hunts. All clients must be reinstalled."
read -r -p "Type DELETE to continue: " CONFIRM
[ "$CONFIRM" = DELETE ] || { echo "Aborted."; exit 1; }

if [ -f .env ]; then
  set -a; . ./version.conf; set +a
  docker compose down --remove-orphans || true
fi
# data/ may contain root-owned files from the old image -> delete via a container
[ -d data ] && docker run --rm -v "$SCRIPT_DIR":/v "$BUSYBOX_IMAGE" rm -rf /v/data
rm -f .env

./initial_setup.sh "$@"
