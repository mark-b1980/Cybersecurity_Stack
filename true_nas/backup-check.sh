#!/bin/bash
# ---------------------------------------------------------------
# backup-check.sh - daily UrBackup check for TrueNAS
#
# Sends an e-mail (through TrueNAS' configured mail settings)
# if any client has no new file backup within MAX_HOURS,
# or if the backup folder is missing/empty.
#
# Run daily as root via System > Advanced Settings > Cron Jobs.
# ---------------------------------------------------------------

BACKUP_DIR="/mnt/Backup/backup/pcs"   # UrBackup storage (= /backups in the container)
MAX_HOURS=26                          # newest file backup must be younger than this
MAIL_TO=""                            # empty = use the admin e-mail configured in TrueNAS
EXCLUDE="urbackup_tmp_files urbackup clients"   # folders in BACKUP_DIR that are not clients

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

  BODY=$(printf "Backup check on $(hostname) at $(date '+%Y-%m-%d %H:%M')\n\n${PROBLEMS}\nChecked clients: ${CHECKED}")
  midclt call -j mail.send "$(jq -n --arg s "BACKUP ALERT: $(hostname)" --arg t "$BODY" --arg to "$MAIL_TO" \
    '{subject: $s, text: $t, to: ($to | split(" "))}')" >/dev/null
  echo -e "$PROBLEMS"
  exit 1
fi

echo "OK: $CHECKED clients have a file backup newer than ${MAX_HOURS}h"
