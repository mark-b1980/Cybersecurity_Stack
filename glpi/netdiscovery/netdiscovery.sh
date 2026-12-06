#!/bin/bash
# ---------------------------------------------------------------
# soc-netdiscovery - entry point of the glpi-netdiscovery container (README 5.5).
#
# Once a day at NETDISCOVERY_HOUR: discovers every address of NETDISCOVERY_RANGES (ping, ARP,
# SNMP with NETDISCOVERY_SNMP credentials), inventories the SNMP devices (netinventory: model,
# serial, ports, connected MACs) and sends the results to GLPI with the inventory login.
# Devices answering only ping / ARP appear in GLPI as "Unmanaged"; SNMP devices as network
# devices or printers.
#
#   soc-netdiscovery          daemon (container default)
#   soc-netdiscovery once     one run now:  docker compose exec netdiscovery soc-netdiscovery once
#
# Settings: /soc/settings.env, written by restart.sh from .env (never edit it here).
# Status: /soc/data/last_run (time, devices, result). A failed run is reported to the stack
# message port 5142 (alert "SOC - Stack message received").
# ---------------------------------------------------------------
set -uo pipefail
AGENT=/opt/glpi-agent/AppRun
DATA=/soc/data
WORK=$DATA/work

report() {  # report <message> - stack message (port 5142 on this host, network_mode host)
  echo "$(date -Is) $1" >&2
  logger -n 127.0.0.1 -P 5142 -d -t glpi-netdiscovery "$1" 2>/dev/null || true
}

run() {
  # shellcheck disable=SC1091
  . /soc/settings.env
  if [ -z "${RANGES:-}" ]; then echo "$(date -Is) no ranges configured (NETDISCOVERY_RANGES) - nothing to do"; return 0; fi
  rm -rf "$WORK"; mkdir -p "$WORK"; : > "$DATA/last_discovery.log"
  local creds=() r rc=0 start; start=$(date +%s)
  for c in ${SNMP_CREDENTIALS:-}; do creds+=(--credentials "$c"); done
  # --timeout 1 (SNMP, seconds): without it an address with no device waits ~2 minutes for SNMP
  for r in $RANGES; do                       # first-last
    echo "$(date -Is) discovering ${r%-*} - ${r#*-} ..."
    GLPIAGENT_SCRIPT=glpi-netdiscovery "$AGENT" --first "${r%-*}" --last "${r#*-}" "${creds[@]}" \
      --threads "${THREADS:-20}" --timeout 1 --inventory --save "$WORK" >>"$DATA/last_discovery.log" 2>&1 || rc=$?
  done
  local found inv; found=$(find "$WORK/netdiscovery" -name '*.xml' 2>/dev/null | wc -l)
  inv=$(find "$WORK/netinventory" -name '*.xml' 2>/dev/null | wc -l)
  if [ "$found" -gt 0 ]; then
    # netdiscovery/ before netinventory/ (alphabetical): GLPI creates the devices, then adds the details
    GLPIAGENT_SCRIPT=glpi-injector "$AGENT" -R -r -d "$WORK" --ca-cert-file /soc/ca.crt --url "$URL" \
      >"$DATA/last_inject.log" 2>&1 || rc=$?
  fi
  local left; left=$(find "$WORK" -name '*.xml' 2>/dev/null | wc -l)   # -r removes what GLPI accepted
  local msg="ranges: $RANGES; devices found: $found, SNMP inventories: $inv, not accepted by GLPI: $left, $(( $(date +%s) - start ))s"
  printf '%s %s\n' "$(date -Is)" "$msg" > "$DATA/last_run"
  if [ "$rc" -ne 0 ] || [ "$left" -gt 0 ]; then
    report "Network discovery for GLPI failed ($msg) - docker compose logs netdiscovery, glpi/data/netdiscovery/last_*.log"
  else
    echo "$(date -Is) done - $msg"
  fi
}

[ "${1:-}" = once ] && { run; exit; }

while true; do                                # daily at NETDISCOVERY_HOUR (local time, TZ)
  . /soc/settings.env
  now=$(date +%s); next=$(date -d "today ${HOUR:-2}:00" +%s)
  [ "$next" -le "$now" ] && next=$(date -d "tomorrow ${HOUR:-2}:00" +%s)
  echo "$(date -Is) next run: $(date -d "@$next" -Is)"
  sleep $(( next - now ))
  run
done
