#!/usr/bin/env bash
# ---------------------------------------------------------------
# stack_event.sh - send a message to the ELK stack syslog port (5142)
# and to the local syslog. Use it from backup, cron and other scripts.
#
# Usage: stack_event.sh <severity> <tag> <message>
#   severity: emerg alert crit err warning notice info debug
#   example:  stack_event.sh err urbackup "file backup of host x failed"
#
# Or source it and call the function:
#   source stack_event.sh; stack_event err mybackup "something failed"
# ---------------------------------------------------------------

STACK_SYSLOG_HOST="${STACK_SYSLOG_HOST:-127.0.0.1}"   # ELK host (127.0.0.1 on the stack host itself)
STACK_SYSLOG_PORT="${STACK_SYSLOG_PORT:-5142}"

stack_event() {
  local sev="$1" tag="$2"; shift 2
  # TCP: delivery errors are noticed; RFC 5424 includes the time zone
  logger --tcp --rfc5424 --server "$STACK_SYSLOG_HOST" --port "$STACK_SYSLOG_PORT" \
         -p "user.$sev" -t "$tag" -- "$*" 2>/dev/null \
    || logger -p "user.err" -t stack_event "could not send to ${STACK_SYSLOG_HOST}:${STACK_SYSLOG_PORT}: [$tag] $*"
  logger -p "user.$sev" -t "$tag" -- "$*"   # local copy
}

# Run directly (not sourced)
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  [[ $# -ge 3 ]] || { echo "Usage: $0 <severity> <tag> <message>" >&2; exit 1; }
  stack_event "$@"
fi
