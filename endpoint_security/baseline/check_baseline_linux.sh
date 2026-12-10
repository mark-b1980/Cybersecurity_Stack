#!/bin/bash
# ---------------------------------------------------------------
# check_baseline_linux.sh - READ-ONLY check of a Linux host against the SOC baseline and the SOC
# enrollment: prints every setting with OK / WARN / FAIL. Changes nothing, logs nothing.
#
#   sudo bash check_baseline_linux.sh [--stack <IP of the SOC stack>]
#
# Baseline (same limits as soc-baseline-linux.sh - keep them in sync): disk encryption (LUKS),
# screen lock (dconf GNOME / Cinnamon / MATE, XFCE, KDE, shell TMOUT), password rules, USB logging.
# Enrollment / agents: stored --skip, enroll log, timers, last baseline result, Elastic Agent
# (Fleet connection, Fleet Server certificate against the CA the agent trusts), Velociraptor,
# GLPI Agent, Sysmon for Linux, ports of the stack.
# Exit code: 0 = no FAIL, 1 = at least one FAIL.
# ---------------------------------------------------------------
set -uo pipefail
STACK=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --stack) STACK="${2:-}"; shift 2 ;;
    *) echo "usage: $0 [--stack <IP>]"; exit 2 ;;
  esac
done
[[ "$(id -u)" -eq 0 ]] || { echo "Run as root (sudo) - several settings can only be read as root."; exit 2; }
LOCK_SECONDS=900; LOCK_MIN=$((LOCK_SECONDS / 60)); MIN_PW_LENGTH=12   # limits of soc-baseline-linux.sh
ENROLL_DIR=/var/lib/soc-enroll; BASE_DIR=/var/lib/soc-baseline
declare -a A=() C=() S=() D=()
r() { A+=("$1"); C+=("$2"); S+=("$3"); D+=("$4"); }
has() { command -v "$1" >/dev/null 2>&1; }
SKIP="$(cat "$ENROLL_DIR/skip" 2>/dev/null) $(cat "$BASE_DIR/skip" 2>/dev/null)"

# ============================== Baseline ===============================================
# --- disk encryption ---
enc_bad=()
for m in / /home; do
  mountpoint -q "$m" || [[ "$m" == / ]] || continue
  src="$(findmnt -no SOURCE "$m" 2>/dev/null)"
  lsblk -s -no TYPE "$src" 2>/dev/null | grep -qx crypt || enc_bad+=("$m")
done
if [[ " $SKIP " == *" encryption "* ]]; then r Baseline "Disk encryption" SKIP "skipped on this host${enc_bad:+ - not encrypted: ${enc_bad[*]}}"
elif [[ ${#enc_bad[@]} -eq 0 ]]; then r Baseline "Disk encryption" OK "root (and /home) on LUKS"
else r Baseline "Disk encryption" FAIL "not encrypted: ${enc_bad[*]}"; fi
# --- screen lock ---
K=/etc/dconf/db/local.d/00-soc-screenlock
if has dconf || [[ -d /etc/dconf ]] || has gnome-shell || has cinnamon-session || has mate-session || has light-locker; then
  if ! grep -qs "idle-delay=uint32 ${LOCK_SECONDS}" "$K"; then r Baseline "Screen lock (dconf)" FAIL "$K missing / other value"
  elif [[ ! -f /etc/dconf/db/local || /etc/dconf/db/local -ot "$K" ]]; then r Baseline "Screen lock (dconf)" FAIL "keys written but database not compiled (dconf update)"
  elif [[ ! -s /etc/dconf/db/local.d/locks/soc-screenlock ]]; then r Baseline "Screen lock (dconf)" FAIL "keys not locked against user changes"
  else r Baseline "Screen lock (dconf)" OK "GNOME / Cinnamon: ${LOCK_SECONDS} s, MATE: ${LOCK_MIN} min, lock delay 0, locked"; fi
  # effective value for logged-in GNOME users (user setting would show here if the lock failed)
  for u in $(who | awk '{print $1}' | sort -u); do
    uid="$(id -u "$u" 2>/dev/null)" || continue
    [[ -S "/run/user/$uid/bus" ]] || continue
    v="$(sudo -u "$u" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" gsettings get org.gnome.desktop.session idle-delay 2>/dev/null)"
    l="$(sudo -u "$u" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" gsettings get org.gnome.desktop.screensaver lock-enabled 2>/dev/null)"
    [[ -n "$v" ]] && r Baseline "Screen lock ($u, effective)" "$([[ "$v" == "uint32 ${LOCK_SECONDS}" && "$l" == true ]] && echo OK || echo WARN)" "idle-delay $v, lock-enabled $l"
  done
fi
if has xfce4-session; then
  XFC=/etc/xdg/xfce4/xfconf/xfce-perchannel-xml
  if has xfce4-screensaver; then f="$XFC/xfce4-screensaver.xml"; elif has light-locker; then f="$XFC/xfce4-power-manager.xml"; else f=""; fi
  if [[ -z "$f" ]]; then r Baseline "Screen lock (XFCE)" FAIL "no screen locker (xfce4-screensaver / light-locker)"
  elif grep -qs 'written by soc-baseline' "$f" && grep -qs 'locked="' "$f"; then r Baseline "Screen lock (XFCE)" OK "$f (locked for: $(grep -o 'locked="[^"]*"' "$f" | head -1 | cut -d'"' -f2))"
  else r Baseline "Screen lock (XFCE)" FAIL "$f not written by the baseline / not locked"; fi
fi
if has plasmashell || has kwin_x11 || has kwin_wayland; then
  grep -qs "Timeout\[\$i\]=${LOCK_MIN}" /etc/xdg/kscreenlockerrc && r Baseline "Screen lock (KDE)" OK "/etc/xdg/kscreenlockerrc ${LOCK_MIN} min, no grace" \
    || r Baseline "Screen lock (KDE)" FAIL "/etc/xdg/kscreenlockerrc missing / other value"
fi
grep -qs "^TMOUT=${LOCK_SECONDS}" /etc/profile.d/soc-tmout.sh && r Baseline "Shell timeout" OK "TMOUT=${LOCK_SECONDS} (readonly)" || r Baseline "Shell timeout" FAIL "/etc/profile.d/soc-tmout.sh missing"
# --- password rules ---
pw=()
grep -qs "^minlen = ${MIN_PW_LENGTH}" /etc/security/pwquality.conf.d/50-soc.conf || pw+=("pwquality minlen")
grep -rqs pam_pwquality /etc/pam.d/ || pw+=("pam_pwquality not in /etc/pam.d")
[[ "$(awk '/^PASS_MAX_DAYS/{print $2}' /etc/login.defs)" -ge 99999 ]] 2>/dev/null || pw+=("PASS_MAX_DAYS forces changes")
lo="no pam_faillock (report only)"; grep -rqs pam_faillock /etc/pam.d/ && lo="pam_faillock active"
[[ ${#pw[@]} -eq 0 ]] && r Baseline "Password rules" OK "min ${MIN_PW_LENGTH} chars, no expiry; $lo" || r Baseline "Password rules" FAIL "${pw[*]}; $lo"
# --- USB logging ---
[[ -s /etc/udev/rules.d/90-soc-usb.rules ]] && r Baseline "USB logging" OK "udev rule (syslog tag soc-usb)" || r Baseline "USB logging" FAIL "/etc/udev/rules.d/90-soc-usb.rules missing"

# ============================== Enrollment / agents ====================================
r Enrollment "Stored --skip" INFO "$(cat "$ENROLL_DIR/skip" 2>/dev/null || echo none)"
for t in soc-enroll.timer soc-baseline.timer; do
  if systemctl is-enabled -q "$t" 2>/dev/null; then
    r Enrollment "$t" OK "$(systemctl show "$t" -p LastTriggerUSec -p NextElapseUSecRealtime --value 2>/dev/null | paste -sd' ' | sed 's/^/last \/ next: /')"
  else r Enrollment "$t" FAIL "not enabled"; fi
done
if [[ -f /var/log/soc-enroll.log ]]; then
  err="$(tail -400 /var/log/soc-enroll.log | grep -E 'FAIL|ERROR|error|NOT COMPLETE' | tail -3 | paste -sd'|')"
  r Enrollment "soc-enroll.log" "$([[ -n "$err" ]] && echo WARN || echo OK)" "last: $(tail -1 /var/log/soc-enroll.log)${err:+ | errors: $err}"
else r Enrollment "soc-enroll.log" FAIL "/var/log/soc-enroll.log missing - host never enrolled?"; fi
if [[ -f "$BASE_DIR/status.json" ]]; then
  r Enrollment "Last baseline run" "$(grep -q '"compliant": true' "$BASE_DIR/status.json" && echo OK || echo WARN)" \
    "$(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(d["time"][:19], "compliant" if d["compliant"] else "NOT compliant")' "$BASE_DIR/status.json" 2>/dev/null)"
else r Enrollment "Last baseline run" FAIL "$BASE_DIR/status.json missing - baseline never ran"; fi

svc() {  # svc <unit> <label>
  if ! systemctl cat "$1" >/dev/null 2>&1; then r Agents "$2" FAIL "$1 not installed"; return 1; fi
  st="$(systemctl is-active "$1" 2>/dev/null)"; en="$(systemctl is-enabled "$1" 2>/dev/null)"
  r Agents "$2" "$([[ "$st" == active ]] && echo OK || echo FAIL)" "$1 $st / $en"
}
[[ -z "$STACK" ]] && STACK="$(grep -rhoE "^BASE_URL='https://[^/:']+" "$ENROLL_DIR" /usr/local/sbin/soc-enroll* 2>/dev/null | head -1 | sed -E "s#^BASE_URL='https://##")"
# --- Elastic Agent ---
svc elastic-agent "Elastic Agent"
if has elastic-agent; then
  out="$(elastic-agent status 2>&1)"
  ver="$(elastic-agent version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
  sum="$(echo "$out" | grep -iE 'fleet|status:' | head -4 | tr -s ' ' | paste -sd'/')"
  echo "$out" | grep -qiE 'FAILED|DEGRADED|x509|certificate|unknown authority|connection refused|timeout' \
    && r Agents "Elastic Agent status" FAIL "version $ver - $sum" || r Agents "Elastic Agent status" OK "version $ver - $sum"
fi
CA=/etc/elastic-stack-ca/ca.crt
if [[ -n "$STACK" && -f "$CA" ]]; then
  if v="$(echo | timeout 8 openssl s_client -connect "$STACK:8220" -CAfile "$CA" 2>/dev/null | grep -m1 'Verify return code')"; then
    [[ "$v" == *"0 (ok)"* ]] && r Agents "Fleet Server certificate" OK "signed by the CA the agent trusts ($CA)" \
      || r Agents "Fleet Server certificate" FAIL "$v - stack reinstalled? elastic-agent uninstall --force --skip-fleet-audit, then enroll again"
  else r Agents "Fleet Server certificate" FAIL "$STACK:8220 not reachable"; fi
elif [[ ! -f "$CA" ]]; then r Agents "Fleet Server certificate" WARN "$CA missing (agent not installed by the SOC enrollment?)"; fi
# --- Velociraptor, GLPI, Sysmon ---
svc velociraptor_client "Velociraptor"
svc glpi-agent "GLPI Agent"
if systemctl cat sysmon >/dev/null 2>&1; then svc sysmon "Sysmon for Linux"; else r Agents "Sysmon for Linux" INFO "not installed (optional)"; fi
# --- network to the stack ---
if [[ -n "$STACK" ]]; then
  for p in "8220 Fleet Server" "9200 Elasticsearch (agent data)" "8000 Velociraptor frontend" "8443 GLPI / enrollment"; do
    set -- $p
    timeout 3 bash -c "</dev/tcp/$STACK/$1" 2>/dev/null && r Network "$STACK:$1" OK "${*:2}" || r Network "$STACK:$1" FAIL "${*:2}"
  done
else r Network "Stack address" WARN "unknown - run with --stack <IP of the SOC stack>"; fi

# ============================== Report =================================================
. /etc/os-release 2>/dev/null
printf '\nSOC baseline check - %s (%s) - %s\n\n' "$(hostname)" "${PRETTY_NAME:-Linux}" "$(date '+%Y-%m-%d %H:%M')"
declare -A COL=([OK]=32 [FAIL]=31 [WARN]=33 [SKIP]=36 [INFO]=37)
nf=0; nw=0
for i in "${!A[@]}"; do
  [[ "${S[$i]}" == FAIL ]] && nf=$((nf + 1)); [[ "${S[$i]}" == WARN ]] && nw=$((nw + 1))
  if [[ -t 1 ]]; then printf '\e[%sm[%-4s]\e[0m ' "${COL[${S[$i]}]}" "${S[$i]}"; else printf '[%-4s] ' "${S[$i]}"; fi
  printf '%-11s %-30s %s\n' "${A[$i]}" "${C[$i]}" "${D[$i]}"
done
printf '\n%d FAIL, %d WARN\n' "$nf" "$nw"
[[ $nf -eq 0 ]]
