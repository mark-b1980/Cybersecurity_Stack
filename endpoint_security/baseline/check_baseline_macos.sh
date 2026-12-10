#!/bin/bash
# ---------------------------------------------------------------
# check_baseline_macos.sh - READ-ONLY check of a Mac against the SOC baseline and the SOC
# enrollment: prints every setting with OK / WARN / FAIL. Changes nothing, logs nothing.
#
#   sudo bash check_baseline_macos.sh [--stack <IP of the SOC stack>]
#
# Baseline (same limits as soc-baseline-macos.sh - keep them in sync): FileVault + key escrow,
# screen lock (screen saver, display sleep, password after lock), password rules, firewall +
# Gatekeeper, automatic updates, USB logging.
# Enrollment / agents: stored --skip, enroll log, launchd jobs, last baseline result, Elastic Agent
# (Fleet connection, Fleet Server certificate against the CA the agent trusts), GLPI Agent, ports.
# bash 3.2 (macOS): no associative arrays, no "set -u".
# Exit code: 0 = no FAIL, 1 = at least one FAIL.
# ---------------------------------------------------------------
STACK=""
while [ $# -gt 0 ]; do
  case "$1" in
    --stack) STACK="${2:-}"; shift 2 ;;
    *) echo "usage: $0 [--stack <IP>]"; exit 2 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo) - several settings can only be read as root."; exit 2; }
LOCK_SECONDS=900; MIN_PW_LENGTH=12; MAX_FAILED=10                      # limits of soc-baseline-macos.sh
ENROLL_DIR=/var/db/soc-enroll; BASE_DIR=/var/db/soc-baseline
OUT=""; NF=0; NW=0
r() {  # r <area> <check> <state> <detail>
  [ "$3" = FAIL ] && NF=$((NF + 1)); [ "$3" = WARN ] && NW=$((NW + 1))
  OUT="${OUT}$(printf '[%-4s] %-11s %-30s %s' "$3" "$1" "$2" "$4")
"
}
SKIP="$(cat "$ENROLL_DIR/skip" 2>/dev/null) $(cat "$BASE_DIR/skip" 2>/dev/null)"
CONSOLE_USER="$(stat -f %Su /dev/console 2>/dev/null)"; [ "$CONSOLE_USER" = root ] && CONSOLE_USER=""
LOCAL_USERS="$(dscl . -list /Users UniqueID 2>/dev/null | awk '$2 >= 501 {print $1}')"

# ============================== Baseline ===============================================
fv="$(fdesetup status 2>/dev/null | head -1)"
case "$fv" in
  *"FileVault is On"*)
    if [ -f "$BASE_DIR/filevault-defer.plist" ]; then r Baseline FileVault FAIL "on - recovery key NOT escrowed yet (retried daily)"
    elif [ -s "$BASE_DIR/escrowed" ]; then r Baseline FileVault OK "on - recovery key in GLPI"
    else r Baseline FileVault OK "on (enabled before the SOC baseline - key not escrowed by the SOC)"; fi ;;
  *"in progress"*) r Baseline FileVault OK "$fv" ;;
  *) case " $SKIP " in
       *" encryption "*) r Baseline FileVault SKIP "skipped on this Mac - $fv" ;;
       *) r Baseline FileVault FAIL "${fv:-fdesetup status failed}" ;;
     esac ;;
esac
lock_bad=""
for u in $LOCAL_USERS; do
  cur="$(sudo -u "$u" defaults -currentHost read com.apple.screensaver idleTime 2>/dev/null)"
  if [ -z "$cur" ]; then cur="$(defaults read /Library/Preferences/com.apple.screensaver idleTime 2>/dev/null)"; src=system; else src=user; fi
  if [ -z "$cur" ] || [ "$cur" -eq 0 ] || [ "$cur" -gt $LOCK_SECONDS ]; then lock_bad="$lock_bad $u:${cur:-unset}"; fi
done
ds="$(pmset -g custom 2>/dev/null | awk '$1 == "displaysleep" {print $2}' | sort -n | tail -1)"
{ [ -z "$ds" ] || [ "$ds" -eq 0 ] || [ "$ds" -gt 15 ]; } && lock_bad="$lock_bad display-sleep:${ds:-?}min"
[ -z "$lock_bad" ] && r Baseline "Screen saver / display sleep" OK "screen saver <= ${LOCK_SECONDS} s for all users, display sleep ${ds} min" \
                   || r Baseline "Screen saver / display sleep" FAIL "too late / off:$lock_bad"
if [ -n "$CONSOLE_USER" ]; then
  delay="$(sudo -u "$CONSOLE_USER" sysadminctl -screenLock status 2>&1 | sed -n 's/.*screenLock delay is \(.*\)$/\1/p' | head -1)"
  case "$delay" in
    immediate) r Baseline "Password after lock" OK "immediate ($CONSOLE_USER)" ;;
    off) r Baseline "Password after lock" FAIL "off ($CONSOLE_USER) - System Settings > Lock Screen" ;;
    "") r Baseline "Password after lock" WARN "could not be read ($CONSOLE_USER)" ;;
    *) r Baseline "Password after lock" WARN "after $delay ($CONSOLE_USER) - not immediate" ;;
  esac
else r Baseline "Password after lock" INFO "nobody logged in - not checked"; fi
gp="$(pwpolicy -getglobalpolicy 2>/dev/null)"; pw=""
echo "$gp" | grep -q "minChars=$MIN_PW_LENGTH" || pw="$pw min-length"
echo "$gp" | grep -q "maxFailedLoginAttempts=$MAX_FAILED" || pw="$pw lockout"
[ -z "$pw" ] && r Baseline "Password rules" OK "min $MIN_PW_LENGTH chars, lockout after $MAX_FAILED" || r Baseline "Password rules" FAIL "missing:$pw"
fw="$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null)"; gk="$(spctl --status 2>/dev/null)"; fb=""
echo "$fw" | grep -qi enabled || fb="$fb firewall-off"
echo "$gk" | grep -q "assessments enabled" || fb="$fb Gatekeeper-off"
[ -z "$fb" ] && r Baseline "Firewall / Gatekeeper" OK "both on" || r Baseline "Firewall / Gatekeeper" FAIL "$fb"
ub=""
for k in AutomaticCheckEnabled AutomaticDownload CriticalUpdateInstall; do
  [ "$(defaults read /Library/Preferences/com.apple.SoftwareUpdate "$k" 2>/dev/null)" = 1 ] || ub="$ub $k"
done
[ -z "$ub" ] && r Baseline "Automatic updates" OK "check, download, security updates on" || r Baseline "Automatic updates" FAIL "off:$ub"
{ [ -x /usr/local/sbin/soc-usb-log ] && launchctl print system/com.soc.usb >/dev/null 2>&1; } \
  && r Baseline "USB logging" OK "launchd com.soc.usb" || r Baseline "USB logging" FAIL "launchd job com.soc.usb missing"

# ============================== Enrollment / agents ====================================
r Enrollment "Stored --skip" INFO "$(cat "$ENROLL_DIR/skip" 2>/dev/null || echo none)"
for j in com.soc.enroll com.soc.baseline; do
  if launchctl print "system/$j" >/dev/null 2>&1; then
    r Enrollment "launchd $j" OK "loaded, last exit $(launchctl print "system/$j" 2>/dev/null | awk -F'= ' '/last exit code/{print $2; exit}')"
  else r Enrollment "launchd $j" FAIL "not loaded"; fi
done
if [ -f /var/log/soc-enroll.log ]; then
  err="$(tail -400 /var/log/soc-enroll.log | grep -E 'FAIL|ERROR|error|NOT COMPLETE' | tail -3 | paste -sd'|' -)"
  if [ -n "$err" ]; then r Enrollment soc-enroll.log WARN "last: $(tail -1 /var/log/soc-enroll.log) | errors: $err"
  else r Enrollment soc-enroll.log OK "last: $(tail -1 /var/log/soc-enroll.log)"; fi
else r Enrollment soc-enroll.log FAIL "/var/log/soc-enroll.log missing - Mac never enrolled?"; fi
last="$(grep 'soc-baseline-status' /var/log/soc-status.log 2>/dev/null | tail -1)"
if [ -n "$last" ]; then
  echo "$last" | grep -q "NOT COMPLIANT" && r Enrollment "Last baseline run" WARN "$(echo "$last" | cut -c1-160)" || r Enrollment "Last baseline run" OK "$(echo "$last" | cut -c1-160)"
else r Enrollment "Last baseline run" FAIL "no soc-baseline-status line in /var/log/soc-status.log"; fi

[ -z "$STACK" ] && STACK="$(grep -rhoE "^BASE_URL='https://[^/:']+" "$ENROLL_DIR" /usr/local/sbin/soc-enroll* 2>/dev/null | head -1 | sed -E "s#^BASE_URL='https://##")"
EA=/Library/Elastic/Agent/elastic-agent
if [ -x "$EA" ]; then
  out="$("$EA" status 2>&1)"
  ver="$("$EA" version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
  sum="$(echo "$out" | grep -iE 'fleet|status:' | head -4 | tr -s ' ' | paste -sd'/' -)"
  if echo "$out" | grep -qiE 'FAILED|DEGRADED|x509|certificate|unknown authority|connection refused|timeout'; then
    r Agents "Elastic Agent" FAIL "version $ver - $sum"
  else r Agents "Elastic Agent" OK "version $ver - $sum"; fi
else r Agents "Elastic Agent" FAIL "$EA not installed"; fi
CA="/Library/Application Support/ElasticStackCA/ca.crt"
if [ -n "$STACK" ] && [ -f "$CA" ]; then
  v="$(echo | openssl s_client -connect "$STACK:8220" -CAfile "$CA" 2>/dev/null | grep -m1 'Verify return code')"
  case "$v" in
    *"0 (ok)"*) r Agents "Fleet Server certificate" OK "signed by the CA the agent trusts" ;;
    "") r Agents "Fleet Server certificate" FAIL "$STACK:8220 not reachable" ;;
    *) r Agents "Fleet Server certificate" FAIL "$v - stack reinstalled? elastic-agent uninstall --force --skip-fleet-audit, then enroll again" ;;
  esac
elif [ ! -f "$CA" ]; then r Agents "Fleet Server certificate" WARN "$CA missing"; fi
if launchctl print system/org.glpi-project.glpi-agent >/dev/null 2>&1; then r Agents "GLPI Agent" OK "launchd org.glpi-project.glpi-agent loaded"
else r Agents "GLPI Agent" FAIL "launchd org.glpi-project.glpi-agent not loaded"; fi
if [ -n "$STACK" ]; then
  for p in "8220:Fleet Server" "9200:Elasticsearch (agent data)" "8443:GLPI / enrollment"; do
    port="${p%%:*}"
    nc -z -G 3 "$STACK" "$port" >/dev/null 2>&1 && r Network "$STACK:$port" OK "${p#*:}" || r Network "$STACK:$port" FAIL "${p#*:}"
  done
else r Network "Stack address" WARN "unknown - run with --stack <IP of the SOC stack>"; fi

# ============================== Report =================================================
printf '\nSOC baseline check - %s (macOS %s) - %s\n\n' "$(hostname -s)" "$(sw_vers -productVersion 2>/dev/null)" "$(date '+%Y-%m-%d %H:%M')"
printf '%s' "$OUT"
printf '\n%d FAIL, %d WARN\n' "$NF" "$NW"
[ "$NF" -eq 0 ]
