#!/bin/bash
# ---------------------------------------------------------------
# soc-baseline-macos.sh - SOC endpoint baseline for macOS (Apple Silicon / Intel, macOS 13+):
# apply and check the settings of the IT security policy, report to the SIEM.
# Written for the bash 3.2 that ships with macOS.
#
# Usage (root):  sudo bash soc-baseline-macos.sh [--config soc-baseline.json]     apply + check
#                sudo bash soc-baseline-macos.sh --check                         only check
#                sudo bash soc-baseline-macos.sh --skip encryption   don't switch on / check FileVault
#                     on this Mac (stored, also used by the daily run; --skip none removes it).
#                     Reported in every status as "[skipped: encryption]" - temporary only.
#
#   FileVault        on. If off: deferred enablement - the user is asked for the password at the next
#                    logout / login; the recovery key is then encrypted with the stack's public key and
#                    stored in GLPI (key escrow, like BitLocker without AD) before the key file is deleted.
#                    Without escrow config (--config) FileVault is not switched on (no place for the key).
#   Screen lock      screen saver after 15 minutes (all users), display sleep <= 15 minutes; the
#                    password delay can't be set without the user's password -> checked and reported
#   Password rules   at least 12 characters, account lockout after 10 failed logons (pwpolicy)
#   Firewall         application firewall on; Gatekeeper on (check only)
#   Updates          automatic check, download and installation of security updates
#   USB logging      launchd watches /Volumes: every new USB volume -> status log, tag soc-usb
#                    (SIEM rule "SOC - USB storage device connected") - nothing is blocked
#
# Installs itself to /usr/local/sbin/soc-baseline with a daily launchd job (com.soc.baseline).
# Result: /var/db/soc-baseline/status.json and syslog-format lines in /var/log/soc-status.log
# (read by the Elastic Agent, policy "macOS Endpoints"): tag soc-baseline on a change of state
# (-> SIEM rule "SOC - Endpoint baseline not met"), soc-baseline-status on every run (compliance hunt).
# ---------------------------------------------------------------
set -o pipefail
CHECK=0; SKIP_ARG=""; CONFIG=""
while [ $# -gt 0 ]; do
  case "$1" in
    --check) CHECK=1; shift ;;
    --skip) SKIP_ARG="${2:-}"; shift 2 ;;
    --config) CONFIG="${2:-}"; shift 2 ;;
    *) echo "usage: $0 [--check] [--skip encryption|none] [--config soc-baseline.json]"; exit 2 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo)."; exit 1; }
LOCK_SECONDS=900
MIN_PW_LENGTH=12
MAX_FAILED=10
STATE_DIR=/var/db/soc-baseline
STATUS_LOG=/var/log/soc-status.log
mkdir -p "$STATE_DIR"; chmod 700 "$STATE_DIR"
case "$SKIP_ARG" in
  "") ;;
  none) rm -f "$STATE_DIR/skip" ;;
  encryption) echo encryption > "$STATE_DIR/skip" ;;
  *) echo "--skip: only 'encryption' or 'none'"; exit 2 ;;
esac
SKIPPED="$(cat "$STATE_DIR/skip" 2>/dev/null)"
if [ -n "$CONFIG" ]; then                                # keep the escrow config for the daily runs
  [ -f "$CONFIG" ] || { echo "--config: $CONFIG not found"; exit 2; }
  [ "$CONFIG" -ef "$STATE_DIR/soc-baseline.json" ] || install -m 600 "$CONFIG" "$STATE_DIR/soc-baseline.json"
fi
CFG="$STATE_DIR/soc-baseline.json"
cfg() { [ -f "$CFG" ] && plutil -extract "$1" raw -o - "$CFG" 2>/dev/null; }

RESULTS=""; FAILED=""
result() {  # result <name> <1|0> <detail>
  local tag=OK; [ "$2" = 1 ] || { tag=FAIL; FAILED="${FAILED:+$FAILED|}$1: $3"; }
  RESULTS="${RESULTS}[$tag] $1: $3
"
}
apply() { [ $CHECK -eq 0 ]; }
status_line() {  # status_line <tag> <message> - syslog format, read by the Elastic Agent
  printf '%s %s %s[%d]: %s\n' "$(LC_ALL=C date '+%b %e %H:%M:%S')" "$(hostname -s)" "$1" "$$" "$2" >> "$STATUS_LOG"
  logger -t "$1" "$2" 2>/dev/null || true
}
CONSOLE_USER="$(stat -f %Su /dev/console 2>/dev/null)"
[ "$CONSOLE_USER" = root ] && CONSOLE_USER=""
LOCAL_USERS="$(dscl . -list /Users UniqueID 2>/dev/null | awk '$2 >= 501 {print $1}')"

# --- 1. FileVault ---------------------------------------------------------------------------
escrow_key() {  # escrow_key <recovery key> -> 0 when the stack accepted it
  local url user pw pem ca body enc id
  url="$(cfg EscrowUrl)"; user="$(cfg EscrowUser)"; pw="$(cfg EscrowPassword)"; pem="$(cfg EscrowPublicKeyPem)"
  [ -n "$url" ] && [ -n "$pem" ] || return 1
  ca="$(mktemp)"; cfg EscrowCaPem > "$ca"
  printf '%s\n' "$pem" > "$STATE_DIR/escrow.pub.pem"
  # RSA-OAEP (SHA-1) - the same as soc-baseline-windows.ps1; only the stack host can decrypt it
  enc="$(printf '%s' "$1" | openssl pkeyutl -encrypt -pubin -inkey "$STATE_DIR/escrow.pub.pem" -pkeyopt rsa_padding_mode:oaep 2>/dev/null | base64 | tr -d '\n')"
  [ -n "$enc" ] || enc="$(printf '%s' "$1" | openssl rsautl -encrypt -oaep -pubin -inkey "$STATE_DIR/escrow.pub.pem" 2>/dev/null | base64 | tr -d '\n')"
  id="{$(uuidgen | tr 'a-f' 'A-F')}"
  body="$(printf '{"type":"filevault","host":"%s","serial":"%s","volume":"/","protector":"%s","time":"%s","key":"%s"}' \
    "$(hostname -s | tr -cd 'A-Za-z0-9._-' | cut -c1-64)" \
    "$(ioreg -rd1 -c IOPlatformExpertDevice | awk -F'"' '/IOPlatformSerialNumber/{print $4}' | tr -cd 'A-Za-z0-9 ._/-')" \
    "$id" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$enc")"
  if [ -n "$enc" ] && curl -fsS --cacert "$ca" -u "$user:$pw" -H 'Content-Type: application/json' \
       --data-binary "$body" -o /dev/null "$url"; then
    rm -f "$ca"; echo "$id" >> "$STATE_DIR/escrowed"; return 0
  fi
  rm -f "$ca"; return 1
}
DEFER="$STATE_DIR/filevault-defer.plist"
fv="$(fdesetup status 2>/dev/null)"
if [ -f "$DEFER" ]; then                                 # deferred enablement done -> escrow the key
  key="$(plutil -extract RecoveryKey raw -o - "$DEFER" 2>/dev/null)"
  if [ -n "$key" ]; then
    if escrow_key "$key"; then rm -f "$DEFER"; fv_escrow="recovery key stored in GLPI"
    else fv_escrow="recovery key NOT stored yet (stack not reachable?) - retried daily"; fi
  fi
fi
case "$fv" in
  *"FileVault is On"*)
    if [ -n "$fv_escrow" ]; then detail="on - $fv_escrow"
    elif [ -s "$STATE_DIR/escrowed" ]; then detail="on - recovery key stored in GLPI"
    else detail="on (switched on before the SOC baseline - keep the recovery key in the password manager)"; fi
    if [ -f "$DEFER" ]; then result "FileVault" 0 "$detail"; else result "FileVault" 1 "$detail"; fi ;;
  *"Encryption in progress"*) result "FileVault" 1 "encryption in progress" ;;
  *)
    if echo " $SKIPPED " | grep -q " encryption "; then
      result "FileVault" 1 "SKIPPED on this Mac (--skip encryption) - FileVault off"
    elif echo "$fv" | grep -qi "deferred"; then
      result "FileVault" 0 "off - switched on at the next logout / login of ${CONSOLE_USER:-the user} (password prompt)"
    elif [ -z "$(cfg EscrowUrl)" ]; then
      result "FileVault" 0 "off - not switched on: no key escrow configured (--config soc-baseline.json from the enrollment)"
    elif apply && [ -n "$CONSOLE_USER" ]; then
      if fdesetup enable -defer "$DEFER" -forceatlogout 0 -dontaskatlogout >/dev/null 2>&1; then
        chmod 600 "$DEFER" 2>/dev/null
        result "FileVault" 0 "off - deferred enablement set: switched on at the next login of $CONSOLE_USER"
      else
        result "FileVault" 0 "off - could not set up deferred enablement (fdesetup) - switch it on by hand"
      fi
    else
      result "FileVault" 0 "off - nobody logged in, switched on with the user's next login"
    fi ;;
esac

# --- 2. Screen lock ------------------------------------------------------------------------
lock_bad=""
if apply; then
  defaults write /Library/Preferences/com.apple.screensaver idleTime -int $LOCK_SECONDS
  for u in $LOCAL_USERS; do
    home="$(dscl . -read "/Users/$u" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
    [ -d "$home/Library/Preferences" ] || continue
    cur="$(sudo -u "$u" defaults -currentHost read com.apple.screensaver idleTime 2>/dev/null)"
    if [ -z "$cur" ] || [ "$cur" -eq 0 ] || [ "$cur" -gt $LOCK_SECONDS ]; then
      sudo -u "$u" defaults -currentHost write com.apple.screensaver idleTime -int $LOCK_SECONDS 2>/dev/null
    fi
  done
  ds="$(pmset -g custom 2>/dev/null | awk '$1 == "displaysleep" {print $2}' | sort -n | tail -1)"
  if [ -z "$ds" ] || [ "$ds" -eq 0 ] || [ "$ds" -gt 15 ]; then pmset -a displaysleep 15 >/dev/null 2>&1; fi
fi
for u in $LOCAL_USERS; do
  cur="$(sudo -u "$u" defaults -currentHost read com.apple.screensaver idleTime 2>/dev/null)"
  [ -n "$cur" ] && { [ "$cur" -eq 0 ] || [ "$cur" -gt $LOCK_SECONDS ]; } && lock_bad="$lock_bad screensaver($u)"
done
ds="$(pmset -g custom 2>/dev/null | awk '$1 == "displaysleep" {print $2}' | sort -n | tail -1)"
{ [ -z "$ds" ] || [ "$ds" -eq 0 ] || [ "$ds" -gt 15 ]; } && lock_bad="$lock_bad display-sleep(${ds:-?}min)"
delay=""
if [ -n "$CONSOLE_USER" ]; then                           # password after screen saver / sleep
  delay="$(sudo -u "$CONSOLE_USER" sysadminctl -screenLock status 2>&1 | sed -n 's/.*screenLock delay is \(.*\)$/\1/p' | head -1)"
  case "$delay" in
    immediate|"") ;;
    off) lock_bad="$lock_bad password-after-lock-off($CONSOLE_USER)" ;;
    *) n="$(echo "$delay" | tr -cd '0-9')"; [ -n "$n" ] && [ "$n" -gt $LOCK_SECONDS ] && lock_bad="$lock_bad password-delay-$delay($CONSOLE_USER)" ;;
  esac
fi
if [ -z "$lock_bad" ]; then
  result "Screen lock" 1 "15 min screen saver + display sleep; password after lock: ${delay:-not checked (nobody logged in)}"
else
  result "Screen lock" 0 "missing:$lock_bad - password after lock: System Settings > Lock Screen > 'Require password ... immediately' (README 2.3)"
fi

# --- 3. Password rules ---------------------------------------------------------------------
apply && pwpolicy -setglobalpolicy "minChars=$MIN_PW_LENGTH maxFailedLoginAttempts=$MAX_FAILED" >/dev/null 2>&1
gp="$(pwpolicy -getglobalpolicy 2>/dev/null)"
pw_bad=""
echo "$gp" | grep -q "minChars=$MIN_PW_LENGTH" || pw_bad="$pw_bad min-length"
echo "$gp" | grep -q "maxFailedLoginAttempts=$MAX_FAILED" || pw_bad="$pw_bad lockout"
if [ -z "$pw_bad" ]; then result "Password rules" 1 "min $MIN_PW_LENGTH chars, lockout after $MAX_FAILED failures, no expiry"
else result "Password rules" 0 "missing:$pw_bad (pwpolicy -getglobalpolicy)"; fi

# --- 4. Firewall + Gatekeeper --------------------------------------------------------------
FW=/usr/libexec/ApplicationFirewall/socketfilterfw
apply && "$FW" --setglobalstate on >/dev/null 2>&1
fw="$("$FW" --getglobalstate 2>/dev/null)"
gk="$(spctl --status 2>/dev/null)"
fw_bad=""
echo "$fw" | grep -qi "enabled" || fw_bad="$fw_bad firewall-off"
echo "$gk" | grep -q "assessments enabled" || fw_bad="$fw_bad Gatekeeper-off"
if [ -z "$fw_bad" ]; then result "Firewall" 1 "application firewall on, Gatekeeper on"
else result "Firewall" 0 "missing:$fw_bad (Gatekeeper: System Settings > Privacy & Security)"; fi

# --- 5. Automatic updates ------------------------------------------------------------------
SU=/Library/Preferences/com.apple.SoftwareUpdate
if apply; then
  for k in AutomaticCheckEnabled AutomaticDownload CriticalUpdateInstall ConfigDataInstall AutomaticallyInstallMacOSUpdates; do
    defaults write "$SU" "$k" -bool true
  done
fi
up_bad=""
for k in AutomaticCheckEnabled AutomaticDownload CriticalUpdateInstall; do
  [ "$(defaults read "$SU" "$k" 2>/dev/null)" = 1 ] || up_bad="$up_bad $k"
done
if [ -z "$up_bad" ]; then result "Updates" 1 "automatic check, download and security updates on"
else result "Updates" 0 "off:$up_bad"; fi

# --- 6. USB logging ------------------------------------------------------------------------
USBSCRIPT=/usr/local/sbin/soc-usb-log
USBPL=/Library/LaunchDaemons/com.soc.usb.plist
if apply; then
  mkdir -p /usr/local/sbin
  cat > "$USBSCRIPT" <<'EOF'
#!/bin/bash
# soc-usb-log - started by launchd (com.soc.usb) when /Volumes changes: logs every new USB volume
# to /var/log/soc-status.log (tag soc-usb, read by the Elastic Agent). Nothing is blocked.
SEEN=/var/db/soc-baseline/usb-seen
touch "$SEEN"
for v in /Volumes/*; do
  [ -d "$v" ] || continue
  info="$(diskutil info "$v" 2>/dev/null)"
  echo "$info" | grep -q "Protocol: *USB" || continue
  id="$(echo "$info" | awk -F': *' '/Volume UUID|Disk \/ Partition UUID/{print $2; exit}')"
  [ -n "$id" ] || id="$v"
  grep -qxF "$id" "$SEEN" && continue
  echo "$id" >> "$SEEN"
  media="$(echo "$info" | awk -F': *' '/Device \/ Media Name/{print $2; exit}')"
  size="$(echo "$info" | awk -F': *' '/Disk Size|Volume Total Space/{print $2; exit}' | cut -d'(' -f1)"
  msg="USB storage connected: volume=$(basename "$v") model=${media:-?} size=${size:-?} id=$id"
  printf '%s %s soc-usb[%d]: %s\n' "$(LC_ALL=C date '+%b %e %H:%M:%S')" "$(hostname -s)" "$$" "$msg" >> /var/log/soc-status.log
done
# forget volumes that are gone, so a stick plugged in again is logged again
for id in $(cat "$SEEN"); do
  diskutil info "$id" >/dev/null 2>&1 || sed -i '' "\|^$id\$|d" "$SEEN"
done
EOF
  chmod 700 "$USBSCRIPT"
  cat > "$USBPL" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.soc.usb</string>
  <key>ProgramArguments</key><array><string>/bin/bash</string><string>/usr/local/sbin/soc-usb-log</string></array>
  <key>WatchPaths</key><array><string>/Volumes</string></array>
  <key>ThrottleInterval</key><integer>5</integer>
</dict></plist>
EOF
  launchctl print system/com.soc.usb >/dev/null 2>&1 || launchctl bootstrap system "$USBPL" 2>/dev/null || true
fi
if [ -x "$USBSCRIPT" ] && launchctl print system/com.soc.usb >/dev/null 2>&1; then
  result "USB logging" 1 "launchd com.soc.usb (tag soc-usb)"
else
  result "USB logging" 0 "launchd job com.soc.usb missing"
fi

# --- install + daily job -------------------------------------------------------------------
if apply; then
  self="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
  [ "$self" = /usr/local/sbin/soc-baseline ] || install -m 700 "$self" /usr/local/sbin/soc-baseline
  PL=/Library/LaunchDaemons/com.soc.baseline.plist
  cat > "$PL" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.soc.baseline</string>
  <key>ProgramArguments</key><array><string>/bin/bash</string><string>/usr/local/sbin/soc-baseline</string></array>
  <key>StartCalendarInterval</key><dict><key>Hour</key><integer>12</integer><key>Minute</key><integer>15</integer></dict>
  <key>RunAtLoad</key><true/>
</dict></plist>
EOF
  launchctl print system/com.soc.baseline >/dev/null 2>&1 || launchctl bootstrap system "$PL" 2>/dev/null || true
  # keep the status log small: last 2000 lines
  [ -f "$STATUS_LOG" ] && [ "$(wc -l < "$STATUS_LOG")" -gt 2000 ] && { tail -1000 "$STATUS_LOG" > "$STATUS_LOG.tmp" && mv "$STATUS_LOG.tmp" "$STATUS_LOG"; }
fi

# --- report ---------------------------------------------------------------------------------
printf '%s' "$RESULTS"
if [ -z "$FAILED" ]; then summary="COMPLIANT"; else summary="NOT COMPLIANT: $FAILED"; fi
[ -n "$SKIPPED" ] && summary="[skipped: $SKIPPED] $summary"   # read by hunt-endpoint-compliance.py
echo "$summary"
compliant=true; [ -n "$FAILED" ] && compliant=false
{ printf '{"time":"%s","host":"%s","compliant":%s,"results":[' "$(date -u +%FT%TZ)" "$(hostname -s)" "$compliant"
  printf '%s' "$RESULTS" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/^/"/' -e 's/$/",/' | tr -d '\n' | sed 's/,$//'
  printf ']}\n'; } > "$STATE_DIR/status.json"
state="$(printf '%s' "$FAILED" | tr '|' '\n' | cut -d: -f1 | paste -sd, -)"
if [ ! -f "$STATE_DIR/last_state" ] || [ "$(cat "$STATE_DIR/last_state")" != "$state" ]; then
  status_line soc-baseline "$summary"
  echo "$state" > "$STATE_DIR/last_state"
fi
# status of every run (no alert, tag soc-baseline-status): read by scripts/hunt-endpoint-compliance.py
status_line soc-baseline-status "SOC baseline status: $summary"
[ -z "$FAILED" ]
