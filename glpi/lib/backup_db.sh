#!/bin/bash
# ---------------------------------------------------------------
# backup_db.sh - consistent dump of the GLPI database to data/backup/db/.
#
# Usage: lib/backup_db.sh [<label>]     (daily 01:00 via /etc/cron.d/soc-stack;
#                                      restart.sh runs it with label "pre-restart")
# Writes glpi-<date>_<time>[-<label>].sql.gz, keeps 14 days. A failure is reported to the
# SIEM (port 5142 -> high alert, process.name "glpi-backup") and exits 1.
# The file backup (UrBackup) copies data/backup/ - never data/live/db.
# ---------------------------------------------------------------
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"   # component folder (this script is in lib/)
cd "$SCRIPT_DIR"
KEEP_DAYS=14

fail() {
  echo "ERROR: $1" >&2
  ../script_samples/stack_event.sh err glpi-backup "GLPI database dump failed: $1" 2>/dev/null || true
  exit 1
}

[ -f .env ] || fail "no .env in $SCRIPT_DIR"
DB_ROOT_PASSWORD="$(grep '^DB_ROOT_PASSWORD=' .env | cut -d= -f2-)"
[ "$(docker inspect -f '{{.State.Running}}' glpi-db 2>/dev/null)" = true ] || fail "container glpi-db is not running"

mkdir -p data/backup/db
OUT="data/backup/db/glpi-$(date +%Y-%m-%d_%H%M)${1:+-$1}.sql.gz"
docker exec -e MYSQL_PWD="$DB_ROOT_PASSWORD" glpi-db \
  mariadb-dump -uroot --single-transaction --routines --triggers --events glpi \
  | gzip > "$OUT.part" || { rm -f "$OUT.part"; fail "mariadb-dump exited with an error"; }
# a valid dump ends with "-- Dump completed"
zcat "$OUT.part" | tail -n 1 | grep -q "Dump completed" || { rm -f "$OUT.part"; fail "dump incomplete"; }
mv "$OUT.part" "$OUT"
chmod 600 "$OUT"
find data/backup/db -name 'glpi-*.sql.gz' -mtime +"$KEEP_DAYS" -delete
echo "OK: $OUT ($(du -h "$OUT" | cut -f1))"
