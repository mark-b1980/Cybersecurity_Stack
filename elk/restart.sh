#!/bin/bash
# Determine script path and cd to the script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
. "$SCRIPT_DIR/../versions.conf"   # BUSYBOX_IMAGE (pinned helper image)
cd "$SCRIPT_DIR"

# All containers except filebeat run as uid 1000 and need to own their data
if [ "$(id -u)" -ne 1000 ]; then
  echo "WARNING: run this script as the user with uid 1000 (data directories must be owned by uid 1000)"
fi

# All data lives in ./data (next to this script):
#   data/certs/     CA + certificates          -> back up
#   data/backup/    snapshot repository        -> back up (consistent export)
#   data/live/      running databases / state  -> EXCLUDE from file backups
#   data/ingest/    drop-in folders for log files
LIVE_DIRS="esdata01 kibana logstash metricbeat filebeat fleet-server"

# Settings added after the first installation: append with their default value
grep -q '^LOG_RETENTION_DAYS=' .env 2>/dev/null || printf '%s\n' \
  '# Days until logs and metrics are deleted (ILM policy soc-retention) - README 1.1; ./restart.sh applies changes' \
  'LOG_RETENTION_DAYS=90' >> .env

# Version pinned in version.conf (in git) - wins over an old STACK_VERSION line in .env, which is removed
set -a; . ./version.conf; set +a
sed -i '/^STACK_VERSION=/d' .env

docker compose down

# One-time migration from the old flat layout (data/esdata01, data/snapshots, ...)
migrate() {  # migrate <old> <new>
  [ -e "./data/$1" ] && [ ! -e "./data/$2" ] || return 0
  echo "Migrating ./data/$1 -> ./data/$2"
  mkdir -p "$(dirname "./data/$2")"
  mv "./data/$1" "./data/$2" 2>/dev/null || docker run --rm -v "$(realpath ./data)":/d "$BUSYBOX_IMAGE" \
    sh -c "mkdir -p \"\$(dirname /d/$2)\" && mv /d/$1 /d/$2"
}
migrate esdata01             live/esdata01
migrate kibanadata           live/kibana
migrate logstashdata01       live/logstash
migrate metricbeatdata01     live/metricbeat
migrate filebeatdata01       live/filebeat
migrate snapshots            backup/snapshots
migrate logstash_ingest_data ingest/logstash
migrate filebeat_ingest_data ingest/filebeat

# Create the bind-mounted directories as the current user (otherwise Docker creates them as root)
mkdir -p ./data/certs ./data/backup/snapshots ./data/ingest/logstash ./data/ingest/filebeat
for d in $LIVE_DIRS; do mkdir -p "./data/live/$d"; done

# Beats refuse config files that are writable by group/others
chmod go-w metricbeat.yml filebeat.yml

# Metricbeat (uid 1000) needs the docker group to read docker.sock
export DOCKER_GID="$(getent group docker | cut -d: -f3)"

docker compose up -d

echo "Waiting 20 seconds for services to start fully ..."
sleep 20
docker compose ps

# Kibana configuration as code (idempotent): agent policies + integrations, detection rules
lib/kibana_setup.sh
lib/agent_enrollment.sh   # enrollment scripts for new hosts -> data/enrollment/ (new CA / tokens after a reinstall)
../enrollment/build_bundle.sh --quiet || echo "WARNING: enrollment bundle not rebuilt - run ../enrollment/build_bundle.sh"
lib/detection_rules.sh
