#!/bin/bash
# ---------------------------------------------------------------
# hard_reset.sh - delete the GVM installation and install it again.
#
# Deletes ALL GVM data (scan configurations, targets, reports, feed data, database) and .env.
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/../versions.conf"   # BUSYBOX_IMAGE (pinned helper image)
cd "$SCRIPT_DIR"

echo "This deletes all GVM data: scan configurations, targets, reports and the feed data."
read -r -p "Type DELETE to continue: " CONFIRM
[ "$CONFIRM" = DELETE ] || { echo "Aborted."; exit 1; }

pkill -f "lib/configure_scans.sh --background" 2>/dev/null || true   # job waiting for the feed of the old installation
[ -f .env ] && (set -a; . ./version.conf; . ./.env; set +a; docker compose down -v --remove-orphans) || true
# data/ contains files of several container users -> delete via a container
[ -d data ] && docker run --rm -v "$SCRIPT_DIR":/v "$BUSYBOX_IMAGE" rm -rf /v/data
rm -f .env

./initial_setup.sh
