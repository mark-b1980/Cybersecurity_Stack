#!/usr/bin/env bash
# ---------------------------------------------------------------
# heartbeat.sh - check that all stack services are up and send an
# hourly sign of life (with a short status report) to the SOC.
#
# Receiver: a push / "dead man's switch" monitor at the SOC:
#   - Healthchecks (healthchecks.io or self-hosted)  -> HB_TYPE=healthchecks
#   - Uptime Kuma push monitor                       -> HB_TYPE=kuma
# The SOC is alerted if the check FAILS and also if NO ping arrives
# (host down, internet down, cron broken).
#
# Only the status text below leaves the site - no log data.
# Activate: copy to scripts/heartbeat.sh - /etc/cron.d/soc-stack runs it hourly. Exit code 0 = all OK.
# ---------------------------------------------------------------
set -uo pipefail

# --- Configuration - adjust per client --------------------------
CLIENT="client-name"                                    # shown in the report
HB_TYPE="healthchecks"                                  # healthchecks | kuma
# Healthchecks: ping URL of the check (success = URL, failure = URL/fail)
HB_URL="https://hc.soc.example/ping/00000000-0000-0000-0000-000000000000"
# Uptime Kuma: push URL WITHOUT parameters, e.g. https://kuma.soc.example/api/push/AbCdEf123
STACK="$HOME/Cybersecurity_Stack"
COMPOSE_PROJECTS="elk gvm velociraptor glpi"                 # folders with a docker-compose.yml
IGNORE_SERVICES=""                                      # services to skip entirely (space-separated)
DISK_MAX_PCT=85                                         # alarm above this usage
DISK_PATHS="/ $STACK"                                   # filesystems to check
# ----------------------------------------------------------------

errors=(); report=()
ok()   { report+=("OK    $*"); }
fail() { report+=("FAIL  $*"); errors+=("$*"); }

# 1. Docker daemon
if docker info >/dev/null 2>&1; then ok "docker daemon"; else fail "docker daemon not running"; fi

# 2. All containers of each compose project: running and (if defined) healthy
for p in $COMPOSE_PROJECTS; do
  dir="$STACK/$p"
  [[ -f "$dir/docker-compose.yml" ]] || { fail "$p: docker-compose.yml missing"; continue; }
  # components with pinned versions (velociraptor, glpi) need version.conf exported for compose
  dc() { (cd "$dir" && set -a && { [[ ! -f version.conf ]] || . ./version.conf; } && set +a && docker compose "$@"); }
  if ! expected=$(dc config --services 2>/dev/null) || [[ -z "$expected" ]]; then
    fail "$p: compose config invalid (.env missing?)"; continue
  fi
  states=$(dc ps -a --format '{{.Service}}|{{.State}}|{{.ExitCode}}|{{.Health}}' 2>/dev/null)
  bad=0
  for svc in $expected; do
    [[ " $IGNORE_SERVICES " == *" $svc "* ]] && continue
    IFS='|' read -r _ state code health <<<"$(grep "^$svc|" <<<"$states")"
    if [[ "$state" == "exited" && "$code" == "0" ]]; then
      continue                                   # one-shot container (setup, feed data) finished OK
    elif [[ "$state" != "running" ]]; then
      fail "$p/$svc: ${state:-not created}${code:+ (exit $code)}"; bad=1
    elif [[ -n "$health" && "$health" != "healthy" ]]; then
      fail "$p/$svc: $health"; bad=1
    fi
  done
  [[ $bad -eq 0 ]] && ok "$p: all services running"
done

# 3. Elasticsearch snapshot of last night (also proves ES is reachable)
if [[ -x "$STACK/elk/lib/snapshot_status.sh" ]]; then
  out=$("$STACK/elk/lib/snapshot_status.sh" 2>&1); rc=$?; out=$(tail -1 <<<"$out")
  if [[ $rc -eq 0 ]]; then ok "elk snapshot: ${out#OK: }"; else fail "elk snapshot: $out"; fi
fi

# 4. Disk usage
for path in $DISK_PATHS; do
  pct=$(df --output=pcent "$path" 2>/dev/null | tail -1 | tr -dc '0-9')
  if [[ -z "$pct" ]]; then fail "disk $path: not found"
  elif (( pct > DISK_MAX_PCT )); then fail "disk $path: ${pct}% used"
  else ok "disk $path: ${pct}% used"; fi
done

# 5. Firewall
if command -v ufw >/dev/null && sudo -n ufw status 2>/dev/null | grep -q "Status: active"; then
  ok "ufw active"
elif systemctl is-active --quiet ufw; then
  ok "ufw service active"
else
  fail "ufw not active"
fi

# --- Build report and send --------------------------------------
status="OK"; [[ ${#errors[@]} -gt 0 ]] && status="FAIL (${#errors[@]})"
body=$(printf '%s\n' "$CLIENT $(hostname) $(date -Is) - $status" "${report[@]}")

case "$HB_TYPE" in
  healthchecks)
    url="$HB_URL"; [[ ${#errors[@]} -gt 0 ]] && url="$HB_URL/fail"
    curl -fsS -m 15 --retry 3 --data-raw "$body" "$url" >/dev/null ;;
  kuma)
    kstatus="up"; [[ ${#errors[@]} -gt 0 ]] && kstatus="down"
    msg="$status"; [[ ${#errors[@]} -gt 0 ]] && msg="$(IFS=';'; echo "${errors[*]}")"
    curl -fsS -m 15 --retry 3 -G "$HB_URL" --data-urlencode "status=$kstatus" \
         --data-urlencode "msg=${msg:0:250}" >/dev/null ;;
esac || logger -p user.err -t heartbeat "could not reach SOC heartbeat endpoint"

echo "$body"
logger -t heartbeat "$status"
# Failures also go to ELK (stack messages, port 5142) for history and Kibana alerting
if [[ ${#errors[@]} -gt 0 ]]; then
  source "$(dirname "$0")/stack_event.sh"
  stack_event err heartbeat "$(IFS=';'; echo "${errors[*]}")"
fi
[[ ${#errors[@]} -eq 0 ]]
