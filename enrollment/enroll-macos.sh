#!/bin/bash
# ---------------------------------------------------------------
# SOC endpoint enrollment - macOS (Apple Silicon / Intel)   (CLIENT_ENROLLMENT_HANDBOOK.md)
#
# TEMPLATE: build_bundle.sh fills in the stack address, login and CA and serves the result at
# https://<stack>:8443/enroll/macos/enroll.sh (GLPI proxy, inventory login).
#
# Installs what is missing and updates what changed: site CA certificates -> Elastic Agent (Fleet)
# -> GLPI Agent (+ server config). A daily launchd job (com.soc.enroll) downloads the newest version
# of this script from the stack and runs it again. Not available for macOS yet: Velociraptor client,
# Sysmon, baseline script (screen lock / FileVault: set them by hand or MDM - handbook 5).
#
# Run once:   sudo bash enroll.sh  [--skip elastic,glpi]
#   --skip is stored in /var/db/soc-enroll/skip and used by every later run; --skip none removes it.
# Log: /var/log/soc-enroll.log
# ---------------------------------------------------------------
set -uo pipefail
BASE_URL='__BASE_URL__'
AUTH_USER='__USER__'
AUTH_PASS='__PASSWORD__'
BUILT='__BUILT__'
CA_PEM="$(cat <<'CA'
__CA_PEM__
CA
)"

SKIP_ARG=""; SELF_UPDATE=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip) SKIP_ARG="${2:-}"; [[ -n "$SKIP_ARG" ]] || { echo "--skip needs a list or 'none'"; exit 2; }; shift 2 ;;
    --no-self-update) SELF_UPDATE=0; shift ;;
    *) echo "usage: $0 [--skip comp1,comp2] [--no-self-update]"; exit 2 ;;
  esac
done
[[ "$(id -u)" -eq 0 ]] || { echo "Run as root (sudo)."; exit 1; }
DIR=/var/db/soc-enroll; FILES=$DIR/files; LOG=/var/log/soc-enroll.log
mkdir -p "$FILES" /etc/soc; chmod 700 "$DIR"
printf '%s\n' "$CA_PEM" > /etc/soc/stack-ca.crt
log() { echo "$(date +%FT%T) $*" | tee -a "$LOG" >&2; }
get() { curl -fsS --retry 3 --cacert /etc/soc/stack-ca.crt -u "${AUTH_USER}:${AUTH_PASS}" -o "$2" "${BASE_URL}$1"; }
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }

log "=== SOC enrollment (bundle $BUILT) on $(hostname)"
get SHA256SUMS "$DIR/SHA256SUMS" && get site.env "$DIR/site.env" || { log "ERROR: stack not reachable"; exit 1; }
# shellcheck disable=SC1091
. "$DIR/site.env"
if [[ -n "$SKIP_ARG" ]]; then                     # components skipped on this host, stored for the later runs
  list="$(tr ',' ' ' <<<"$SKIP_ARG")"
  if [[ " $list " == *" none "* ]]; then rm -f "$DIR/skip"
  else
    for c in $list; do
      [[ " $COMPONENTS " == *" $c "* ]] || { log "ERROR: --skip: unknown component '$c' (valid: $COMPONENTS none)"; exit 2; }
    done
    echo "$list" > "$DIR/skip"
  fi
fi
SKIP=" $(cat "$DIR/skip" 2>/dev/null) "
[[ -n "${SKIP// }" ]] && log "Skipped on this host:${SKIP%% }  (change: --skip ... / --skip none)"
fetch() {
  local want; want="$(awk -v n="$1" '$2 == n {print $1}' "$DIR/SHA256SUMS")"
  [[ -n "$want" ]] || { log "ERROR: $1 is not in the bundle"; return 1; }
  if [[ ! -f "$FILES/$1" || "$(sha "$FILES/$1")" != "$want" ]]; then
    get "$1" "$FILES/$1.part" || return 1
    [[ "$(sha "$FILES/$1.part")" == "$want" ]] || { rm -f "$FILES/$1.part"; log "ERROR: SHA-256 of $1"; return 1; }
    mv "$FILES/$1.part" "$FILES/$1"
  fi
  echo "$FILES/$1"
}
if [[ $SELF_UPDATE -eq 1 ]]; then
  new="$(fetch enroll.sh)" || exit 1
  if ! cmp -s "$new" /usr/local/sbin/soc-enroll || [[ "$0" != /usr/local/sbin/soc-enroll ]]; then
    mkdir -p /usr/local/sbin; install -m 700 "$new" /usr/local/sbin/soc-enroll
    exec /usr/local/sbin/soc-enroll --no-self-update     # the stored skip list applies
  fi
fi
FAILED=()
want() { [[ " $COMPONENTS " == *" $1 "* && "$SKIP" != *" $1 "* ]]; }
fail() { FAILED+=("$1"); log "FAILED $1 - $2"; }

for ca in $SITE_CA; do
  p="$(fetch "$ca")" || { fail ca "$ca"; continue; }
  security verify-cert -c "$p" >/dev/null 2>&1 || {
    security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$p" && log "CA certificate trusted: $ca"; }
done

if want elastic && [[ ! -d /Library/Elastic/Agent ]]; then
  log "Installing Elastic Agent ..."
  s="$(fetch elastic-enroll.sh)" && bash "$s" >>"$LOG" 2>&1 || fail elastic "elastic-enroll.sh"
fi

if want glpi; then
  if [[ "$(uname -m)" == arm64 ]]; then pkg="$GLPI_MAC_ARM64"; else pkg="$GLPI_MAC_X86_64"; fi
  if p="$(fetch "$pkg")" && cfg="$(fetch glpi-agent-soc.cfg)" && ca="$(fetch glpi-ca.crt)"; then
    state="$(sha "$p")$(sha "$cfg")"
    if [[ "$(cat "$DIR/state.glpi" 2>/dev/null)" != "$state" || ! -d /Applications/GLPI-Agent ]]; then
      log "Installing / updating GLPI Agent ..."
      if installer -pkg "$p" -target / >>"$LOG" 2>&1; then
        mkdir -p /Applications/GLPI-Agent/etc/conf.d
        install -m 600 "$ca" /Applications/GLPI-Agent/etc/glpi-ca.crt
        install -m 600 "$cfg" /Applications/GLPI-Agent/etc/conf.d/glpi-agent-soc.cfg
        launchctl kickstart -k system/org.glpi-project.glpi-agent >/dev/null 2>&1 || true
        echo "$state" > "$DIR/state.glpi"
      else fail glpi "installer"; fi
    fi
  else fail glpi "download"; fi
fi

PL=/Library/LaunchDaemons/com.soc.enroll.plist
if [[ ! -f $PL ]]; then
  cat > $PL <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.soc.enroll</string>
  <key>ProgramArguments</key><array><string>/bin/bash</string><string>/usr/local/sbin/soc-enroll</string></array>
  <key>StartCalendarInterval</key><dict><key>Hour</key><integer>11</integer><key>Minute</key><integer>30</integer></dict>
  <key>RunAtLoad</key><true/>
</dict></plist>
EOF
  launchctl bootstrap system $PL 2>/dev/null || launchctl load $PL 2>/dev/null || true
fi

if [[ ${#FAILED[@]} -gt 0 ]]; then log "Done with errors: ${FAILED[*]}"; exit 1; fi
log "Done - all components installed and up to date."
