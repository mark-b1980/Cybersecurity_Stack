#!/bin/bash
# ---------------------------------------------------------------
# configure_scans.sh - creates the weekly GVM scans of all site networks (README "Scans").
# The tasks need the scan config "Full and fast", which only exists once gvmd has loaded the feed
# (about 1 h after the first start). So restart.sh runs it with --background: if the feed is not
# loaded yet, a background job waits for it (up to 12 h), creates the scans and reports a failure
# or timeout to the stack message port 5142 - nobody has to come back for it. The hourly cron job
# (/etc/cron.d/soc-stack) is the safety net and picks up new site networks.
#
#   lib/configure_scans.sh               create what is missing now, print the result
#   lib/configure_scans.sh --background  same; if the feed is still loading: wait in the background
#                                        (log: data/configure_scans.log)
#
# Settings in .env (restart.sh after a change):
#   GVM_SCAN_RANGES   CIDR or first-last, space-separated; off = no scans created;
#                     empty = all site networks (elk/lib/site_networks.py: the /24 of every
#                     DNS_SERVERS IP + this host's networks, without GUEST_NETWORKS)
#   GVM_SCAN_DAY      weekday of the first scan (MO..SU, default SA)
#   GVM_SCAN_HOUR     start hour of the first scan (site time zone: TIMEZONE in custom_vars.conf, default 20)
#   GVM_SCAN_SPACING  hours between the networks (default 3)
#   GVM_SCAN_PORTS    iana-tcp (default: all IANA TCP ports) or tcp-udp100 (all TCP + top 100 UDP)
#   GVM_SCAN_MAX_HOSTS / GVM_SCAN_MAX_CHECKS  load per scan: hosts at the same time (default 5) and
#                     tests per host at the same time (default 3) - set on every SOC task (not running)
#   GVM_MAX_SCANS     (docker-compose.yml, ospd-openvas) scans at the same time, default 1 - the others queue
# Existing scans are never changed (except the load limits) or deleted (adjust them in the web UI); a new network gets
# its own target, schedule and task. Exit 0 ok / feed not loaded yet / waiting job active, 1 error.
# ---------------------------------------------------------------
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$SCRIPT_DIR"
[ -f .env ] || { echo "ERROR: no .env - run ./initial_setup.sh first"; exit 1; }
set -a; . ./version.conf; . ./.env; set +a

# site time zone (ELK custom_vars.conf TIMEZONE), else the host's
TZ_SITE="$(sed -n 's/^TIMEZONE=\([^ #]*\).*/\1/p' ../elk/detection_rules/custom_vars.conf 2>/dev/null)"
[ -z "$TZ_SITE" ] && TZ_SITE="$(timedatectl show -p Timezone --value 2>/dev/null || echo Europe/Vienna)"
RANGES="${GVM_SCAN_RANGES:-}"
[ -z "$RANGES" ] && RANGES="$(../elk/lib/site_networks.py)"
[ "$RANGES" = off ] && { echo "GVM scans: off (GVM_SCAN_RANGES)"; exit 0; }
[ -z "$RANGES" ] && { echo "WARNING: no networks for GVM scans (ELK DNS_SERVERS empty?) - set GVM_SCAN_RANGES"; exit 0; }

create() {   # one attempt; prints the result, returns 0 ok, 3 feed not loaded, other = error
  local out rc
  # shellcheck disable=SC2086
  out="$(docker compose run --rm -T --no-deps -v "$SCRIPT_DIR/lib/configure_scans.gmp.py:/soc/configure_scans.gmp.py:ro" \
    gvm-tools gvm-script --gmp-username admin --gmp-password "$PASSWORD" socket /soc/configure_scans.gmp.py \
    "$TZ_SITE" "${GVM_SCAN_DAY:-SA}" "${GVM_SCAN_HOUR:-20}" \
    "${GVM_SCAN_SPACING:-3}" "${GVM_SCAN_PORTS:-iana-tcp}" "${GVM_SCAN_MAX_HOSTS:-5}" "${GVM_SCAN_MAX_CHECKS:-3}" \
    $RANGES 2>&1)"
  rc=$?
  if [ $rc -ne 0 ] && grep -q "Could not connect to socket" <<<"$out"; then
    echo "gvmd is starting (API socket not ready yet)"; return 3    # like the feed: wait and retry
  fi
  echo "$out" | grep -v -E "^ *(Container|Network) "
  return $rc
}
fail() {
  echo "ERROR: $1"
  "$SCRIPT_DIR/../script_samples/stack_event.sh" err gvm-scans "$1" 2>/dev/null || true
  exit 1
}

# one run at a time (the background job holds the lock while it waits for the feed)
LOG="${DATA_ROOT_DIR:-./data}/configure_scans.log"
exec 9>"${DATA_ROOT_DIR:-./data}/.configure_scans.lock"
if ! flock -n 9; then
  echo "GVM scans: a background job is waiting for the feed and creates them (log: $LOG)"
  exit 0
fi

create; rc=$?
case $rc in
  0) exit 0 ;;
  3) ;;
  *) fail "Creating the GVM scans failed (exit $rc) - run gvm/lib/configure_scans.sh" ;;
esac
if [ "${1:-}" != --background ]; then
  echo "GVM scans: gvmd / the feed is not ready yet - they are created once it is ready (background job of restart.sh / hourly cron job)"
  exit 0
fi

# --background: wait for the feed in a detached job (keeps the lock), check every 5 minutes for up to 12 h
(
  trap '' HUP
  echo "$(date -Is) waiting for the feed ..."
  for _ in $(seq 1 144); do
    sleep 300
    create; rc=$?
    case $rc in
      0) echo "$(date -Is) GVM scans created"; exit 0 ;;
      3) ;;
      *) fail "Creating the GVM scans failed (exit $rc) - run gvm/lib/configure_scans.sh, log $LOG" ;;
    esac
  done
  fail "GVM feed still not loaded after 12 h - no scans created; docker compose logs gvmd in gvm/, then gvm/lib/configure_scans.sh"
) >>"$LOG" 2>&1 </dev/null &
disown
echo "GVM scans: gvmd / the feed is not ready yet (feed: about 1 h on a new installation) - a background job creates the"
echo "           scans as soon as it is ready and alerts if that fails. Progress: $LOG"
exit 0
