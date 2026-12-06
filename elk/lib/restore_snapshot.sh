#!/bin/bash
# ---------------------------------------------------------------
# restore_snapshot.sh - restore Elasticsearch (all data streams,
# indices, Kibana objects, Fleet, users, ILM, pipelines) from a
# snapshot in ./data/backup/snapshots.
#
# Usage: lib/restore_snapshot.sh            -> restore the newest successful snapshot
#        lib/restore_snapshot.sh <name>     -> restore this snapshot
#
# WARNING: the current Elasticsearch data (./data/live/esdata01) is DELETED.
#
# Requirements on a new host (see README.md "Restore"):
#   - same .env (passwords, ENCRYPTION_KEY)
#   - restored ./data/certs   (same CA, otherwise agents can't connect)
#   - restored ./data/backup/snapshots
# ---------------------------------------------------------------
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # component folder (this script is in lib/)
. "$SCRIPT_DIR/../versions.conf"   # BUSYBOX_IMAGE (pinned helper image)
cd "$SCRIPT_DIR"

REPO="daily"
ELASTIC_PASSWORD="$(grep -s '^ELASTIC_PASSWORD=' .env | cut -d= -f2-)"
ES_PORT="$(grep -s '^ES_PORT=' .env | cut -d= -f2-)"
ES_URL="https://localhost:${ES_PORT:-9200}"

[[ -n "$ELASTIC_PASSWORD" ]] || { echo "ERROR: ELASTIC_PASSWORD missing in .env" >&2; exit 1; }
[[ -f ./data/certs/ca/ca.crt ]] || { echo "ERROR: ./data/certs is missing - restore it first" >&2; exit 1; }
[[ -n "$(ls -A ./data/backup/snapshots 2>/dev/null)" ]] || { echo "ERROR: ./data/backup/snapshots is empty - restore it first" >&2; exit 1; }

es() {  # es <METHOD> <path> [json]
  curl -s --cacert ./data/certs/ca/ca.crt -u "elastic:${ELASTIC_PASSWORD}" \
       -H "Content-Type: application/json" -X "$1" "$ES_URL/$2" ${3:+-d "$3"}
}

echo "This DELETES the current Elasticsearch data in ./data/live/esdata01 and restores from a snapshot."
read -r -p "Type YES to continue: " answer
[[ "$answer" == "YES" ]] || { echo "Aborted."; exit 1; }

# 1. Stop everything and wipe the Elasticsearch data (owned by uid 1000, done in a container to be safe)
set -a; . ./version.conf; set +a
docker compose down
docker run --rm -v "$(realpath ./data/live/esdata01)":/esdata "$BUSYBOX_IMAGE" sh -c 'rm -rf /esdata/* /esdata/.[!.]* ; true'

# 2. Start only Elasticsearch - nothing may write data before the restore
docker compose up -d es01
docker compose stop setup >/dev/null 2>&1 || true
echo "Waiting for Elasticsearch ..."
until es GET "_cluster/health" | grep -qE '"status":"(green|yellow)"'; do sleep 5; done

# 3. Register the repository (read-only during the restore) and pick the snapshot
es PUT "_snapshot/$REPO" '{"type":"fs","settings":{"location":"/usr/share/elasticsearch/snapshots","readonly":true}}' >/dev/null
SNAPSHOT="${1:-$(es GET "_cat/snapshots/$REPO?h=id,status&s=end_epoch" | awk '$2 == "SUCCESS" { s = $1 } END { print s }')}"
[[ -n "$SNAPSHOT" ]] || { echo "ERROR: no successful snapshot found" >&2; exit 1; }
echo "Restoring snapshot: $SNAPSHOT"

# 4. Restore all data streams / indices + global state (templates, ILM, pipelines)
#    + all feature states (Kibana, Fleet, security). Dot-indices are left out,
#    system data comes back via the feature states.
RESULT=$(es POST "_snapshot/$REPO/$SNAPSHOT/_restore?wait_for_completion=true" \
              '{"indices":"*,-.*","include_global_state":true}')
if ! echo "$RESULT" | grep -q '"failed":0'; then
  echo "ERROR: restore failed or incomplete:" >&2
  echo "$RESULT" >&2
  exit 1
fi
echo "$RESULT" | grep -o '"shards":{[^}]*}'

# 5. Make the repository writable again and start the whole stack
#    (the setup container re-applies repository, SLM and templates)
es PUT "_snapshot/$REPO" '{"type":"fs","settings":{"location":"/usr/share/elasticsearch/snapshots","compress":true}}' >/dev/null
bash restart.sh

echo "Restore of $SNAPSHOT done. Check Kibana and the Fleet agent status."
