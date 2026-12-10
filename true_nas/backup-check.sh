#!/bin/bash
# ---------------------------------------------------------------
# backup-check.sh - daily UrBackup check for TrueNAS
#
# Sends an e-mail (through TrueNAS' configured mail settings)
# and a message to the SIEM (stack port 5142, SIEM_HOST) if
#  - any client has no new file backup within MAX_HOURS,
#  - the backup folder is missing/empty,
#  - an enabled replication task (off-site copy) or cloud sync
#    task failed in its last run (or did not run for JOB_MAX_HOURS),
#  - a ZFS pool is not ONLINE, its last scrub found errors or is older
#    than SCRUB_MAX_DAYS (newer TrueNAS versions moved the scrub
#    schedule to the storage page - a lost schedule goes unnoticed).
# Every run also writes its result to the local syslog (tag
# backup-check), which the TrueNAS forwards to the SIEM (5144).
#
# Run daily as root via System > Advanced Settings > Cron Jobs.
# ---------------------------------------------------------------

BACKUP_DIR="/mnt/Backup/backup/pcs"   # UrBackup storage (= /backups in the container)
MAX_HOURS=26                          # newest file backup must be younger than this
MAIL_TO=""                            # empty = use the admin e-mail configured in TrueNAS
EXCLUDE="urbackup_tmp_files urbackup clients"   # folders in BACKUP_DIR that are not clients
SIEM_HOST=""                          # IP of the SOC stack host - empty = no SIEM message (e-mail only)
SIEM_PORT=5142                        # stack messages port (every message there raises an alert)
CHECK_JOBS=yes                        # yes = also check replication and cloud sync tasks
JOB_MAX_HOURS=0                       # >0: alert if a task's last run is older (e.g. 50 for daily tasks); 0 = off
SCRUB_MAX_DAYS=35                     # last scrub of every pool must be younger (monthly scrub + margin); 0 = off

PROBLEMS=""
CHECKED=0

if [[ ! -d "$BACKUP_DIR" ]]; then
  PROBLEMS+="Backup folder $BACKUP_DIR does not exist!\n"
else
  for dir in "$BACKUP_DIR"/*/; do
    [[ -d "$dir" ]] || continue
    client=$(basename "$dir")
    [[ " $EXCLUDE " == *" $client "* ]] && continue
    CHECKED=$((CHECKED + 1))

    # UrBackup names file backup folders YYMMDD-HHMM (e.g. 261122-1328)
    newest=$(find "$dir" -mindepth 1 -maxdepth 1 -type d -regextype posix-extended \
               -regex '.*/[0-9]{6}-[0-9]{4}$' -printf '%T@ %f\n' 2>/dev/null \
             | sort -n | tail -1)

    if [[ -z "$newest" ]]; then
      PROBLEMS+="$client: no file backup found at all\n"
      continue
    fi

    ts=${newest%% *}; name=${newest#* }
    age_h=$(( ( $(date +%s) - ${ts%.*} ) / 3600 ))
    if (( age_h > MAX_HOURS )); then
      PROBLEMS+="$client: last file backup $name is ${age_h}h old\n"
    fi
  done

  (( CHECKED == 0 )) && PROBLEMS+="No client folders found in $BACKUP_DIR - backups deleted?\n"
fi

# Replication (off-site copy) and cloud sync tasks: last run failed / too old.
# The field names differ slightly between TrueNAS versions - jq reads them defensively.
JOBS=0
if [[ "$CHECK_JOBS" == yes ]] && command -v midclt >/dev/null; then
  now_ms=$(( $(date +%s) * 1000 ))
  jobs_out=$( {
    midclt call replication.query 2>/dev/null | jq -r --argjson now "$now_ms" --argjson max "$JOB_MAX_HOURS" '
      .[]? | select(.enabled) |
      (.state // {}) as $s | ($s.datetime["$date"]? // $s.datetime // 0) as $t |
      "J\treplication \(.name): " + (
        if ($s.state // "") == "ERROR" then "last run FAILED - " + (($s.error // "") | tostring | .[0:200])
        elif $max > 0 and ($t | type) == "number" and $t > 0 and ($now - $t) > $max * 3600000
          then "last run \((($now - $t) / 3600000) | floor)h ago"
        else "ok" end)'
    midclt call cloudsync.query 2>/dev/null | jq -r --argjson now "$now_ms" --argjson max "$JOB_MAX_HOURS" '
      .[]? | select(.enabled) |
      (.job // {}) as $j | ($j.time_finished["$date"]? // 0) as $t |
      "J\tcloud sync \(.description // .name // .id): " + (
        if (($j.state // "") | test("FAILED|ERROR|ABORTED")) then "last run \($j.state) - " + (($j.error // "") | tostring | .[0:200])
        elif $max > 0 and ($t | type) == "number" and $t > 0 and ($now - $t) > $max * 3600000
          then "last run \((($now - $t) / 3600000) | floor)h ago"
        else "ok" end)'
  } )
  while IFS=$'\t' read -r _ line; do
    [[ -n "$line" ]] || continue
    JOBS=$((JOBS + 1))
    [[ "$line" == *": ok" ]] || PROBLEMS+="$line\n"
  done <<< "$jobs_out"
fi

# ZFS pools: health, last scrub (age and errors). "zpool status" scan line, e.g.
#   scan: scrub repaired 0B in 00:10:12 with 0 errors on Sun Dec  1 03:10:13 2026
#   scan: scrub in progress since Sun Dec  1 03:00:01 2026     (running = fine)
#   scan: resilvered ... on ...                                (no scrub info - not judged)
POOLS=0
if (( SCRUB_MAX_DAYS > 0 )) && command -v zpool >/dev/null; then
  while read -r pool health; do
    [[ -n "$pool" ]] || continue
    POOLS=$((POOLS + 1))
    [[ "$health" == ONLINE ]] || PROBLEMS+="pool $pool: state $health\n"
    scan=$(zpool status "$pool" 2>/dev/null | sed -n 's/^ *scan: //p' | head -1)
    case "$scan" in
      "scrub repaired"*)
        errs=$(sed -n 's/.* with \([0-9]\+\) errors.*/\1/p' <<< "$scan")
        when=$(sed -n 's/.* errors on //p' <<< "$scan")
        ts=$(date -d "$when" +%s 2>/dev/null)
        [[ "${errs:-0}" == 0 ]] || PROBLEMS+="pool $pool: last scrub found $errs errors ($when)\n"
        if [[ -n "$ts" ]]; then
          age_d=$(( ( $(date +%s) - ts ) / 86400 ))
          (( age_d > SCRUB_MAX_DAYS )) && PROBLEMS+="pool $pool: last scrub $age_d days ago (max $SCRUB_MAX_DAYS) - check the scrub schedule (Storage > ZFS Health)\n"
        fi ;;
      "scrub in progress"*|"resilver"*) ;;
      "scrub canceled"*) PROBLEMS+="pool $pool: last scrub was canceled - start one (Storage > ZFS Health > Scrub)\n" ;;
      ""|"none requested"*) PROBLEMS+="pool $pool: never scrubbed - set the scrub schedule (Storage > ZFS Health)\n" ;;
    esac
  done < <(zpool list -H -o name,health 2>/dev/null)
fi

# SIEM: one message per run with problems (raises one alert "SOC - Stack message received").
siem() {
  [[ -n "$SIEM_HOST" ]] || return 0
  logger --tcp --rfc5424 --server "$SIEM_HOST" --port "$SIEM_PORT" -p user.err -t backup-check -- "$1" 2>/dev/null \
    || logger --udp --rfc5424 --server "$SIEM_HOST" --port "$SIEM_PORT" -p user.err -t backup-check -- "$1" 2>/dev/null \
    || logger -p user.err -t backup-check "could not send to the SIEM ${SIEM_HOST}:${SIEM_PORT}"
}

if [[ -n "$PROBLEMS" ]]; then
  # No recipient set: take the e-mail address(es) of the TrueNAS admin users
  if [[ -z "$MAIL_TO" ]]; then
    MAIL_TO=$(midclt call mail.local_administrators_emails 2>/dev/null | jq -r '.[]?' | sort -u | paste -sd' ')
  fi
  if [[ -z "$MAIL_TO" ]]; then
    MAIL_TO=$(midclt call user.query '[["username","in",["truenas_admin","root"]]]' \
              | jq -r '.[].email // empty' | sort -u | paste -sd' ')
  fi
  if [[ -z "$MAIL_TO" ]]; then
    echo "ERROR: no admin e-mail set (Credentials > Users > truenas_admin > Email)" >&2
  fi

  BODY=$(printf "Backup check on $(hostname) at $(date '+%Y-%m-%d %H:%M')\n\n${PROBLEMS}\nChecked clients: ${CHECKED}, tasks: ${JOBS}, pools: ${POOLS}")
  SUMMARY="BACKUP ALERT on $(hostname): $(printf '%b' "$PROBLEMS" | sed '/^$/d' | paste -sd';' | sed 's/;/; /g' | cut -c1-900)"
  logger -p user.err -t backup-check -- "$SUMMARY"   # local syslog -> TrueNAS syslog forwarding (5144)
  siem "$SUMMARY"
  midclt call -j mail.send "$(jq -n --arg s "BACKUP ALERT: $(hostname)" --arg t "$BODY" --arg to "$MAIL_TO" \
    '{subject: $s, text: $t, to: ($to | split(" "))}')" >/dev/null
  echo -e "$PROBLEMS"
  exit 1
fi

MSG="OK: $CHECKED clients have a file backup newer than ${MAX_HOURS}h, $JOBS replication / cloud sync task(s) checked, $POOLS pool(s) healthy and scrubbed within ${SCRUB_MAX_DAYS} days"
logger -p user.info -t backup-check -- "$MSG"   # record only (5144), no alert
echo "$MSG"
