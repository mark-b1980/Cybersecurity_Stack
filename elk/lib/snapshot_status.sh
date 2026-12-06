#!/bin/bash
# ---------------------------------------------------------------
# snapshot_status.sh - show the Elasticsearch snapshots and check
# that the last successful daily snapshot is recent.
#
# Exit code 0 = OK, 1 = no successful snapshot within MAX_HOURS,
# 2 = Elasticsearch not reachable. Usable from cron / monitoring.
# ---------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # component folder (this script is in lib/)
cd "$SCRIPT_DIR"

MAX_HOURS=26
REPO="daily"

ELASTIC_PASSWORD="$(grep -s '^ELASTIC_PASSWORD=' .env | cut -d= -f2-)"
ES_PORT="$(grep -s '^ES_PORT=' .env | cut -d= -f2-)"
ES_URL="https://localhost:${ES_PORT:-9200}"

es() {
  curl -s -f --cacert ./data/certs/ca/ca.crt -u "elastic:${ELASTIC_PASSWORD}" "$ES_URL/$1"
}

if ! LIST=$(es "_cat/snapshots/$REPO?h=id,status,end_epoch,duration,indices&s=end_epoch"); then
  echo "ERROR: Elasticsearch not reachable or repository '$REPO' missing" >&2
  exit 2
fi

echo "Snapshots in repository '$REPO' (./data/backup/snapshots):"
while read -r id status end_epoch duration indices; do
  [[ -n "$id" ]] || continue
  printf "  %-28s %-8s %s  %6s  %s indices\n" "$id" "$status" \
    "$(date -d "@$end_epoch" '+%Y-%m-%d %H:%M')" "$duration" "$indices"
done <<< "$LIST"

LAST_OK=$(echo "$LIST" | awk '$2 == "SUCCESS" { t = $3 } END { print t + 0 }')
if (( LAST_OK == 0 )); then
  echo "ERROR: no successful snapshot found" >&2
  exit 1
fi

AGE_H=$(( ( $(date +%s) - LAST_OK ) / 3600 ))
if (( AGE_H > MAX_HOURS )); then
  echo "ERROR: last successful snapshot is ${AGE_H}h old (max ${MAX_HOURS}h)" >&2
  exit 1
fi

echo "OK: last successful snapshot is ${AGE_H}h old"
