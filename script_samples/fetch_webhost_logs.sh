#!/usr/bin/env bash
# ---------------------------------------------------------------
# fetch_webhost_logs.sh - download all new web server access logs from one
# or more web hosting accounts (each account may host several domains) via
# SSH into the Filebeat ingest folder. Filebeat parses them as Apache / Nginx
# "combined" logs (logs-apache.access-default) -> web attack detection rules.
#
# Accounts: one line per account in webhosts.conf (copy webhosts.conf.sample).
# SSH uses the default keys of the user running the script (~/.ssh/id_ed25519 ...):
# add the PUBLIC key to the web host once; host key must be in ~/.ssh/known_hosts.
#
# Every downloaded remote file is recorded in <ingest folder>/.fetched_<account>,
# so a file is never downloaded (and indexed) twice: the first run fetches the
# whole history, later runs only new files. Files still being written (changed
# within the last 60 minutes, e.g. today's log) are skipped until the next run.
#
# Usage: ./fetch_webhost_logs.sh             all accounts
#        ./fetch_webhost_logs.sh <account>   one account
#
# Exit code 0 = all OK, 1 = at least one account / file failed (each failure is
# reported to ELK port 5142 -> alert "Stack message received").
# ---------------------------------------------------------------
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="${WEBHOSTS_CONF:-$SCRIPT_DIR/webhosts.conf}"
TARGET_DIR="${TARGET_DIR:-$SCRIPT_DIR/../elk/data/ingest/filebeat}"   # Filebeat ingest folder
KEEP_DAYS=14            # delete local copies after n days (already indexed; the .fetched list stays)
MIN_AGE_MIN=60          # only fetch remote files unchanged for n minutes

ONLY="${1:-}"
source "$SCRIPT_DIR/stack_event.sh"
log() { logger -t fetch_webhost_logs "$*"; echo "$*"; }
fail() { log "ERROR: $*"; stack_event err fetch_webhost_logs "$*"; failed=1; }

[[ -r "$CONF" ]] || { log "ERROR: $CONF missing - copy webhosts.conf.sample"; stack_event err fetch_webhost_logs "$CONF missing"; exit 1; }
mkdir -p "$TARGET_DIR"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
failed=0

# local_name <account> <remote file name>
#   access_log_1001-prompts_com_2026-10-03.gz -> webhost_<account>__1001-prompts.com__2026-10-03.log
#   (domain + date go into the file name; the ingest pipeline sets url.domain from it)
local_name() {
  local acc="$1" f="${2%.gz}" date dom
  f="${f%.bz2}"
  date="$(grep -oE '[0-9]{4}-?[0-9]{2}-?[0-9]{2}' <<<"$f" | tail -1)"
  dom="${f%"$date"*}"; dom="${dom#access_log}"; dom="${dom#access.log}"
  dom="$(sed -E 's/^[_.-]+//; s/[_.-]+$//; s/_/./g' <<<"$dom")"
  echo "webhost_${acc}__${dom:-default}__${date:-undated}.log"
}

# fetch_account <account> <ssh_user> <ssh_host> <remote_dir> <file_glob>
fetch_account() {
  local acc="$1" user="$2" host="$3" dir="$4" glob="$5"
  local state="$TARGET_DIR/.fetched_$acc" list new=0 f lf
  touch "$state"
  # one SSH connection for the listing and all downloads (multiplexing)
  local ssh_opts=(-o BatchMode=yes -o ConnectTimeout=30
                  -o ControlMaster=auto -o "ControlPath=$TMP/cm-$acc" -o ControlPersist=60)
  if ! list="$(ssh "${ssh_opts[@]}" "${user}@${host}" \
        "find '$dir' -maxdepth 1 -type f -name '$glob' -mmin +$MIN_AGE_MIN -printf '%f\n'")"; then
    fail "$acc: cannot list ${dir}/${glob} on ${host} (check remote_dir - absolute path recommended, e.g. /www/htdocs/<account>/logs)"; return
  fi
  while read -r f; do
    [[ -z "$f" ]] && continue
    grep -qxF "$f" "$state" && continue                       # already fetched earlier
    lf="$TARGET_DIR/$(local_name "$acc" "$f")"
    if ! scp -q "${ssh_opts[@]}" "${user}@${host}:${dir}/${f}" "$TMP/$f"; then
      fail "$acc: download of $f from $host failed"; continue
    fi
    # unpack under a temp name, rename at the end (Filebeat never reads half-written files)
    case "$f" in
      *.gz)  gunzip -c "$TMP/$f"  > "$lf.part" ;;
      *.bz2) bunzip2 -c "$TMP/$f" > "$lf.part" ;;
      *)     cp "$TMP/$f" "$lf.part" ;;
    esac || { fail "$acc: cannot unpack $f"; rm -f "$lf.part" "$TMP/$f"; continue; }
    mv "$lf.part" "$lf"; rm -f "$TMP/$f"
    echo "$f" >> "$state"
    new=$((new + 1))
  done < <(sort <<<"$list")
  ssh "${ssh_opts[@]}" -O exit "${user}@${host}" 2>/dev/null
  log "OK: $acc: $new new file(s), $(wc -l < "$state") fetched in total"
}

declare -A seen
while read -r acc user host dir glob; do
  [[ -z "$acc" || "$acc" == \#* ]] && continue
  if [[ -n "${seen[$acc]:-}" ]]; then
    fail "account label '$acc' is used twice in $CONF - every line needs its own label"; continue
  fi
  seen[$acc]=1
  [[ -n "$ONLY" && "$acc" != "$ONLY" ]] && continue
  if [[ -z "$glob" ]]; then
    fail "incomplete line for '$acc' in $CONF (5 columns needed)"; continue
  fi
  fetch_account "$acc" "$user" "$host" "$dir" "$glob" </dev/null
done < "$CONF"

# Housekeeping: indexed files are no longer needed (the .fetched list prevents re-download)
find "$TARGET_DIR" -name 'webhost_*.log' -mtime +"$KEEP_DAYS" -delete
exit $failed
