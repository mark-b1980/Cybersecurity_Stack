#!/usr/bin/env bash
# ---------------------------------------------------------------
# fetch_webhost_logs.sh - download yesterday's web server logs from
# a web host via scp and drop them into the Filebeat ingest folder,
# so they are indexed into Elasticsearch automatically.
#
# Assumes SSH key authentication to the web host is already set up
# (key in ~/.ssh, host key in ~/.ssh/known_hosts).
#
# Usage: ./fetch_webhost_logs.sh            -> yesterday's logs
#        ./fetch_webhost_logs.sh 2026-12-01 -> logs of a given day
#
# Exit code 0 = OK, 1 = download failed (check with cron mail / syslog)
# ---------------------------------------------------------------
set -euo pipefail

# --- Configuration - adjust per client --------------------------
SSH_USER="ssh-w0123456"                       # SSH user at the web host
SSH_HOST="w0123456.kasserver.com"             # web host
SSH_KEY="$HOME/.ssh/id_ed25519_webhost"       # private key (already authorised at the host)
REMOTE_DIR="logs"                             # log directory on the web host (relative to home)
# Remote file name for a day; DAY is replaced (format see DATE_FMT).
# Examples: "access_log_DAY.gz", "access.log.DAY", "example.com-DAY.log.gz"
REMOTE_PATTERN="access_log_DAY.gz"
DATE_FMT="%Y-%m-%d"                           # date format used in the remote file name
SITE="pentest-experts.com"                    # label used in the local file name
TARGET_DIR="$HOME/Cybersecurity_Stack/elk/data/ingest/filebeat"   # Filebeat ingest folder
KEEP_DAYS=14                                  # delete downloaded files after n days
# ----------------------------------------------------------------

DAY_ISO="${1:-$(date -d yesterday +%F)}"
DAY="$(date -d "$DAY_ISO" +"$DATE_FMT")"
REMOTE_FILE="${REMOTE_PATTERN//DAY/$DAY}"
LOCAL_FILE="$TARGET_DIR/webhost_${SITE}_${DAY_ISO}.log"   # Filebeat reads *.log only
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

log() { logger -t fetch_webhost_logs "$*"; echo "$*"; }
# Report errors to ELK (stack messages, port 5142)
source "$(dirname "$0")/stack_event.sh"

mkdir -p "$TARGET_DIR"
if [[ -e "$LOCAL_FILE" ]]; then
  log "$LOCAL_FILE already exists - skipping (delete it to download again)"
  exit 0
fi

# BatchMode: never prompt for a password - fail instead (cron has no terminal)
if ! scp -q -o BatchMode=yes -o ConnectTimeout=30 -i "$SSH_KEY" \
     "${SSH_USER}@${SSH_HOST}:${REMOTE_DIR}/${REMOTE_FILE}" "$TMP/"; then
  log "ERROR: download of ${REMOTE_DIR}/${REMOTE_FILE} from ${SSH_HOST} failed"
  stack_event err fetch_webhost_logs "download of ${REMOTE_FILE} from ${SSH_HOST} failed"
  exit 1
fi

# Unpack if compressed, write to a temp name first and rename at the end,
# so Filebeat never reads a half-written file
f="$TMP/$(basename "$REMOTE_FILE")"
case "$f" in
  *.gz)  gunzip -c "$f" > "$LOCAL_FILE.part" ;;
  *.bz2) bunzip2 -c "$f" > "$LOCAL_FILE.part" ;;
  *)     cp "$f" "$LOCAL_FILE.part" ;;
esac
mv "$LOCAL_FILE.part" "$LOCAL_FILE"
log "OK: ${REMOTE_FILE} -> ${LOCAL_FILE} ($(wc -l < "$LOCAL_FILE") lines)"

# Housekeeping: already indexed files are no longer needed
find "$TARGET_DIR" -name "webhost_${SITE}_*.log" -mtime +"$KEEP_DAYS" -delete
